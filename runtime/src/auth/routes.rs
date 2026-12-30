//! `/auth/*` — the only routes that answer without a token.
//!
//! They are runtime-owned in the same sense `/enclave/*` is: refused before
//! dispatch, never forwarded, and unreachable by any guest. That is not a
//! convenience. A guest able to answer under `/auth/` could hand out its own
//! tokens, which is the same as having none.
//!
//! ## Registration: two calls, the whole DKG
//!
//! Registration is open: what it grants is a new, empty tenant and nothing else.
//! It makes the tenant's wallet key, a 2-of-2 between the client and the runtime
//! ([`crate::signer::dkg`]), and the wallet commits first:
//!
//! 1. `register/options` takes the wallet's round one (a commitment and a proof
//!    of knowledge: nothing secret) and answers with the runtime's round one and
//!    the share it deals the wallet. The answer carries this enclave's
//!    attestation, which the client checks, pinning the certificate, before it
//!    sends anything secret.
//! 2. `register/verify` takes the share the wallet deals the runtime, a
//!    signature with the wallet's finished share, and its ECDH partial. Only when
//!    all three verify is anything kept: the runtime's share sealed into the
//!    tenant's record, a region claimed, and the pool created under `k`. A
//!    registration that is abandoned or refused leaves nothing behind.
//!
//! ## Sign-in: a challenge, then a signature
//!
//! `request/options` names the tenant by its group key and the interaction it
//! wants, and gets a single-use challenge ([`super::challenge`]). It is issued
//! whatever key it names, so it cannot be used to learn which keys are tenants.
//! The answer carries this enclave's attestation, which the client checks,
//! pinning the certificate, before it signs anything. `request/verify` carries
//! a signature by the wallet's share over that challenge and the interaction
//! ([`super::approval`]), and the wallet's ECDH partial, from which the runtime
//! derives `k` and opens the pool if it is not open already. A client cannot
//! know whether it is, and is not told, so every sign-in carries the partial.
//!
//! ## Another share: a challenge, then the share
//!
//! `shares/add` gives a wallet key another 2-of-2 ([`crate::signer::dkg::add_share`]): a second
//! wallet share, for a recovery card say, and the runtime's share that goes with it. Its challenge
//! is a `request/options` for a `POST` to it, and a share the key already has signs the new one's
//! public point. Every share a key has is as good as any other here: each signs in, and each
//! may add another.
//!
//! So registration and sign-in have the same shape: an options call whose answer is
//! attested ([`ATTESTED_CALLS`]), then a verify call that does the work, on the
//! certificate that answer named.
//!
//! The options calls keep nothing. Both ids are tickets ([`super::challenge`]):
//! a MAC under this boot's key over what the call was for, which the verify
//! call recomputes from what the client sends back. Anyone may ask for as many
//! as they like, and the runtime is none the fuller for it; a ticket is spent
//! only once an answer to it has verified.
//!
//! Every refusal of who is asking is the same `401`, carries no attestation,
//! and costs the runtime no unsealing.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use serde::Serialize;
use sha2::{Digest, Sha256};
use threshold::dkg::{Round1Package, Round2Package};
use threshold::point;
use threshold::scalar::scalar_from_bytes_allow_zero;
use zeroize::Zeroizing;

use enclave_auth::wire::{
    AddShareRequest, AddShareResponse, RegisterOptionsRequest, RegisterOptionsResponse,
    RegisterVerifyRequest, RegisterVerifyResponse, RequestOptionsRequest, RequestOptionsResponse,
    RequestVerifyRequest, RuntimeDeal, TokenResponse, WirePartial, ADD_SHARE_PATH,
};

use super::approval;
use super::challenge::{ChallengeError, ChallengeStore, TICKET_LEN};
use super::gate::{Denied, Gate, Verified};
use super::token::InteractionScope;
use crate::signer::{seal_share, Keys};
use crate::store::registry::{Member, Place, TenantRecord};
use crate::store::zfs::{Arrival, AttachError, Zfs};
use crate::tenant::{tenant_of, TenantKey};

/// The prefix the guest can never see.
pub const AUTH_PREFIX: &str = "/auth/";

/// The calls whose answers carry this enclave's attestation, and so the only ones that take
/// `x-enclave-nonce`: the first call of a registration and of a sign-in. A client checks the
/// document, and pins the certificate, before it sends anything secret on the verify call that
/// follows.
pub const ATTESTED_CALLS: [&str; 2] = ["/auth/register/options", "/auth/request/options"];

/// How long a registration ticket is good for: the whole DKG on the client's side.
const REGISTRATION_TTL: Duration = Duration::from_secs(300);
/// Ceiling on an `/auth/*` request body.
pub const MAX_BODY: usize = 16 * 1024;

/// What a registration ticket binds: the wallet's round one, as sent.
const REGISTRATION_BINDING: &[u8] = b"aegira/registration/v1";
/// What a sign-in ticket binds: the tenant and the interaction.
const CHALLENGE_BINDING: &[u8] = b"aegira/challenge/v1";

type Body = wasmtime_wasi_http::p2::body::HyperOutgoingBody;

/// An `/auth/*` answer, and whether this enclave attests it.
///
/// Only the options calls' answers are attested ([`ATTESTED_CALLS`]), and only when they succeed:
/// no refusal carries a document.
pub struct AuthResponse {
    pub response: hyper::Response<Body>,
    pub attest: bool,
}

impl std::fmt::Debug for AuthEndpoints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthEndpoints")
            .field("spent_tickets", &self.challenges.outstanding())
            .finish_non_exhaustive()
    }
}

pub struct AuthEndpoints {
    gate: Arc<Gate>,
    /// Each tenant's wallet key, and the operator master the runtime's half is
    /// derived from and sealed under.
    keys: Arc<Keys>,
    zfs: Arc<Zfs>,
    entropy: Arc<dyn nitro_nsm::Nsm>,
    /// Issues and spends the tickets both operations run on.
    challenges: ChallengeStore,
}

impl AuthEndpoints {
    pub fn new(
        gate: Arc<Gate>,
        keys: Arc<Keys>,
        zfs: Arc<Zfs>,
        entropy: Arc<dyn nitro_nsm::Nsm>,
        challenges: ChallengeStore,
    ) -> Self {
        AuthEndpoints {
            gate,
            keys,
            zfs,
            entropy,
            challenges,
        }
    }

    /// Each tenant's wallet key, for the guest's signing to read.
    pub fn keys(&self) -> &Arc<Keys> {
        &self.keys
    }

    fn random_id(&self) -> anyhow::Result<[u8; 16]> {
        let mut id = [0u8; 16];
        self.entropy.get_random(&mut id)?;
        Ok(id)
    }

    /// Answer an `/auth/*` request, or `None` if this is not one. `certificate`
    /// is the SHA-256 of the certificate this connection was served, or
    /// [`approval::NO_CERTIFICATE`] over plain HTTP.
    pub async fn handle(
        &self,
        method: &hyper::Method,
        path: &str,
        body: &[u8],
        certificate: &[u8; 32],
    ) -> Option<AuthResponse> {
        if !path.starts_with(AUTH_PREFIX) {
            return None;
        }
        if method != hyper::Method::POST {
            return Some(refuse(
                hyper::StatusCode::METHOD_NOT_ALLOWED,
                "auth routes are POST",
            ));
        }
        if body.len() > MAX_BODY {
            return Some(refuse(
                hyper::StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            ));
        }

        Some(match &path[AUTH_PREFIX.len()..] {
            "register/options" => self.register_options(body).await,
            "register/verify" => self.register_verify(body, certificate).await,
            "shares/add" => self.add_share(body, certificate).await,
            "request/options" => self.request_options(body).await,
            "request/verify" => self.request_verify(body, certificate).await,
            other => refuse(
                hyper::StatusCode::NOT_FOUND,
                &format!("no auth endpoint {other:?}"),
            ),
        })
    }

    async fn register_options(&self, body: &[u8]) -> AuthResponse {
        let Ok(request) = serde_json::from_slice::<RegisterOptionsRequest>(body) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed request");
        };
        let Ok(wallet) = Round1Package::from_json(&request.dkg.round1_package) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed DKG package");
        };
        let master = match self.master().await {
            Ok(master) => master,
            Err((status, message)) => return refuse(status, message),
        };
        // Derived from the wallet, so the same wallet is dealt the same polynomial: registering
        // again is recovering. Nothing is read here, so this answer says nothing about which
        // wallets are tenants.
        let handle = match crate::signer::dkg::wallet_id(&wallet) {
            Ok(id) => crate::signer::dkg::handle(&id),
            Err(_) => return refuse(hyper::StatusCode::BAD_REQUEST, "malformed DKG package"),
        };
        // The wallet has committed; the runtime answers with its commitment and the share it
        // deals, and keeps nothing: `register/verify` derives the same polynomial again from
        // the same package, which the client sends back with its ticket.
        let deal = match crate::signer::dkg::deal(master, &handle, &wallet) {
            Ok(deal) => deal,
            Err(e) => {
                tracing::info!(reason = %e, "refused a DKG package");
                return refuse(
                    hyper::StatusCode::BAD_REQUEST,
                    "the DKG package did not verify",
                );
            }
        };

        let Ok(nonce) = self.random_id() else {
            return refuse(hyper::StatusCode::INTERNAL_SERVER_ERROR, "unavailable");
        };
        let ticket = self.challenges.issue_for(
            nonce,
            REGISTRATION_TTL,
            &registration_binding(&request.dkg.round1_package),
        );

        AuthResponse {
            response: json(
                hyper::StatusCode::OK,
                &RegisterOptionsResponse {
                    registration_id: b64(&ticket),
                    dkg: RuntimeDeal {
                        round1_package: deal.package.to_json(),
                        round2_package: deal.dealt.to_json(),
                    },
                },
            ),
            attest: true,
        }
    }

    async fn register_verify(&self, body: &[u8], certificate: &[u8; 32]) -> AuthResponse {
        let Ok(request) = serde_json::from_slice::<RegisterVerifyRequest>(body) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed request");
        };
        let Some(ticket) = decode_ticket(&request.registration_id) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed registration id");
        };
        let Ok(wallet) = Round1Package::from_json(&request.dkg.round1_package) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed DKG package");
        };
        let Ok(from_wallet) = Round2Package::from_json(&request.dkg.round2_package) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed DKG package");
        };
        let Some(signature) = hex_array::<64>(&request.signature) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed signature");
        };
        let Some(partial) = request.ecdh.decode() else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed ECDH partial");
        };

        // The ticket this boot issued for exactly this package, within its time. Checked before
        // anything is derived or read.
        if let Err(e) = self
            .challenges
            .check(&ticket, &registration_binding(&request.dkg.round1_package))
        {
            tracing::debug!(reason = %e, "refused a registration ticket");
            return refuse(hyper::StatusCode::FORBIDDEN, "registration expired");
        }
        let handle = match crate::signer::dkg::wallet_id(&wallet) {
            Ok(id) => crate::signer::dkg::handle(&id),
            Err(_) => return refuse(hyper::StatusCode::BAD_REQUEST, "malformed DKG package"),
        };
        let master = match self.master().await {
            Ok(master) => master,
            Err((status, message)) => return refuse(status, message),
        };

        // The key, in memory: nothing is kept until the wallet has shown it holds its half.
        let key = match crate::signer::dkg::register(master, &handle, &wallet, &from_wallet) {
            Ok(registered) => registered.key,
            Err(e) => {
                tracing::info!(reason = %e, "refused a DKG package");
                return refuse(
                    hyper::StatusCode::BAD_REQUEST,
                    "the DKG package did not verify",
                );
            }
        };
        let group_key = key.group_key();
        let tenant = tenant_of(&group_key);
        let message =
            approval::register(&ticket, &group_key, &key.wallet().serialize(), certificate);

        // The wallet finished its share: it signs with it, and makes its partial with it.
        if !threshold::auth::verify_schnorr_signature(
            &point::serialize_compressed(key.wallet_share()),
            &message,
            &signature,
        ) {
            return self.denied(Denied::Signature);
        }
        let (tenant_key, mine) = match crate::signer::tenant_key(&key, &partial, &message) {
            Ok(pair) => pair,
            Err(_) => return self.denied(Denied::Proof),
        };
        // Verified, so spent: the same answer again is refused, however it fared from here.
        if let Err(e) = self.challenges.spend(&ticket) {
            return match e {
                ChallengeError::Full => refuse(hyper::StatusCode::SERVICE_UNAVAILABLE, "try again"),
                _ => refuse(hyper::StatusCode::FORBIDDEN, "registration expired"),
            };
        }

        // Everything verified, so only the wallet's holder learns what follows. Revocation is for
        // good: the same wallet makes the same tenant, so it cannot register its way back.
        let registry = self.zfs.registry();
        match registry.revoked(tenant).await {
            Ok(false) => {}
            Ok(true) => return self.denied(Denied::UnknownTenant),
            Err(e) => {
                tracing::error!(error = format!("{e:#}"), "reading a revocation");
                return refuse(hyper::StatusCode::INTERNAL_SERVER_ERROR, "unavailable");
            }
        }

        // Registering again is recovering: the same wallet makes the same key, so a tenant on
        // record is this one, and its pool opens where it is. Otherwise kept now, in this order:
        // the record with the sealed share and its region, then the pool under `k`.
        let on_record = match registry.tenant(tenant).await {
            Ok(record) => record,
            Err(e) => {
                tracing::error!(error = format!("{e:#}"), "reading a tenant record");
                return refuse(hyper::StatusCode::INTERNAL_SERVER_ERROR, "unavailable");
            }
        };
        let record = match on_record {
            Some(record) => record,
            None => {
                let sealed = match seal_share(master, &tenant, key.secret_share()) {
                    Ok(sealed) => sealed,
                    Err(e) => {
                        tracing::error!(error = format!("{e:#}"), "sealing a wallet key");
                        return refuse(hyper::StatusCode::INTERNAL_SERVER_ERROR, "unavailable");
                    }
                };
                let record = key
                    .record(sealed)
                    .expect("a registration's pair has its handle");
                match registry.register(tenant, record).await {
                    Ok(record) => record,
                    // The same wallet registering at once elsewhere may have written it first.
                    Err(e) => match registry.tenant(tenant).await {
                        Ok(Some(record)) => record,
                        _ => {
                            tracing::error!(error = format!("{e:#}"), "registering a tenant");
                            return refuse(hyper::StatusCode::CONFLICT, "could not register");
                        }
                    },
                }
            }
        };
        // The sealed share's nonce is random, so the record's own is kept; the rest is the key.
        if key.record(record.key.share).as_ref() != Some(&record.key) {
            tracing::warn!(
                tenant = %hex::encode(tenant),
                "a registration made a different key for a tenant on record"
            );
            return refuse(hyper::StatusCode::CONFLICT, "could not register");
        }
        if let Err((status, message)) = self.attach(tenant, record.place, &tenant_key).await {
            return refuse(status, message);
        }
        self.keys.insert(tenant, key);

        tracing::info!(tenant = %hex::encode(tenant), "registered a tenant");
        AuthResponse {
            response: json(
                hyper::StatusCode::OK,
                &RegisterVerifyResponse {
                    tenant_id: hex::encode(tenant),
                    group_key: hex::encode(group_key),
                    ecdh: WirePartial::encode(&mine),
                },
            ),
            attest: false,
        }
    }

    /// A challenge for one interaction of one tenant, with this enclave's attestation.
    /// Unauthenticated by necessity: a client cannot sign until it has one, and checks the
    /// attestation before it does. Issued whatever key it names, so an answer here says nothing
    /// about which keys are tenants; a key that is not one fails at `request/verify`, like any
    /// other refusal. Nothing is kept: the ticket itself says what it is for.
    async fn request_options(&self, body: &[u8]) -> AuthResponse {
        let Ok(request) = serde_json::from_slice::<RequestOptionsRequest>(body) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed request");
        };
        let Some(group_key) = hex_array::<33>(&request.group_key).filter(|k| k[0] == 0x02) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed group key");
        };
        let Ok(nonce) = self.random_id() else {
            return refuse(hyper::StatusCode::INTERNAL_SERVER_ERROR, "unavailable");
        };
        let scope = InteractionScope::new(&request.method, &request.path, request.query.as_deref());
        let ticket = self
            .challenges
            .issue(nonce, &challenge_binding(&tenant_of(&group_key), &scope));
        AuthResponse {
            response: json(
                hyper::StatusCode::OK,
                &RequestOptionsResponse {
                    challenge_id: b64(&ticket),
                },
            ),
            attest: true,
        }
    }

    /// Turn a signed approval into a token for one interaction.
    ///
    /// **What the token authorizes: one interaction at the method, path and
    /// query the client signed.** It commits to no bytes. The client approved
    /// *doing this thing*, not *sending these bytes*, and nothing here should
    /// be described as approval of a payload.
    async fn request_verify(&self, body: &[u8], certificate: &[u8; 32]) -> AuthResponse {
        let Ok(request) = serde_json::from_slice::<RequestVerifyRequest>(body) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed request");
        };
        let Some(ticket) = decode_ticket(&request.challenge_id) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed challenge id");
        };
        let Some(group_key) = hex_array::<33>(&request.group_key).filter(|k| k[0] == 0x02) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed group key");
        };
        let Some(wallet) = hex_array::<32>(&request.wallet) else {
            return refuse(
                hyper::StatusCode::BAD_REQUEST,
                "malformed wallet identifier",
            );
        };
        let Some(signature) = hex_array::<64>(&request.signature) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed signature");
        };
        let Some(partial) = request.ecdh.decode() else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed ECDH partial");
        };

        // The ticket this boot issued for this tenant and this interaction, within its time:
        // checked before the bucket is read. It is spent only once the answer verifies, below.
        let tenant = tenant_of(&group_key);
        let scope = InteractionScope::new(&request.method, &request.path, request.query.as_deref());
        if let Err(e) = self
            .challenges
            .check(&ticket, &challenge_binding(&tenant, &scope))
        {
            return self.denied(Denied::Challenge(e));
        }

        // Who is asking: a tenant on record, not revoked, whose wallet signed exactly this.
        let (record, member) = match self.holder(tenant, wallet).await {
            Ok(found) => found,
            Err(refusal) => return *refusal,
        };
        let group_key = record.key.group_key;
        let message = approval::request(&approval::Request {
            challenge_id: &ticket,
            group_key: &group_key,
            wallet: &member.identifier,
            certificate,
            method: &scope.method,
            path: &scope.path,
            query: scope.query.as_deref(),
        });
        if !threshold::auth::verify_schnorr_signature(&member.verifying_share, &message, &signature)
        {
            return self.denied(Denied::Signature);
        }

        // The pool: opened with `k`, which the wallet's partial and the runtime's share make. The
        // proof first, so a bad partial costs no unsealing.
        let (Ok(x), Ok(verifying_share)) = (
            point::deserialize_compressed(&group_key),
            point::deserialize_compressed(&member.verifying_share),
        ) else {
            return refuse(hyper::StatusCode::INTERNAL_SERVER_ERROR, "unavailable");
        };
        if partial.verify(&x, &verifying_share, &message).is_err() {
            return self.denied(Denied::Proof);
        }
        // Verified, so spent: a second copy of this answer finds it used.
        match self.challenges.spend(&ticket) {
            Ok(()) => {}
            Err(ChallengeError::Full) => {
                tracing::warn!("the spent-ticket set is full: too many sign-ins at once");
                return refuse(hyper::StatusCode::SERVICE_UNAVAILABLE, "try again");
            }
            Err(e) => return self.denied(Denied::Challenge(e)),
        }
        let key = match self.keys.get(tenant, wallet).await {
            Ok(key) => key,
            Err(e) => {
                tracing::error!(error = format!("{e:#}"), "reading a wallet key");
                return refuse(hyper::StatusCode::INTERNAL_SERVER_ERROR, "unavailable");
            }
        };
        let (tenant_key, mine) = match crate::signer::tenant_key(&key, &partial, &message) {
            Ok(pair) => pair,
            Err(_) => return self.denied(Denied::Proof),
        };
        if let Err((status, message)) = self.attach(tenant, record.place, &tenant_key).await {
            return refuse(status, message);
        }

        // Minted here, from the enclave's entropy, and held in exactly two places: this
        // response, and a hash in the store.
        let mut token = [0u8; 32];
        if self.entropy.get_random(&mut token).is_err() {
            return refuse(hyper::StatusCode::INTERNAL_SERVER_ERROR, "unavailable");
        }
        let token = b64(&token);
        let (method, path) = (scope.method.clone(), scope.path.clone());
        let who = Verified {
            tenant_id: tenant,
            wallet,
        };
        let ttl = match self.gate.grant(token.as_bytes(), who, scope) {
            Ok(ttl) => ttl,
            Err(denied) => {
                tracing::warn!(reason = %denied, "could not record an approval");
                return refuse(hyper::StatusCode::SERVICE_UNAVAILABLE, "try again");
            }
        };

        // The token itself is never logged. What identifies this event is the tenant it belongs
        // to and the interaction it is good for.
        tracing::info!(
            tenant = %hex::encode(tenant),
            %method,
            %path,
            "issued an interaction token"
        );
        AuthResponse {
            response: json(
                hyper::StatusCode::OK,
                &TokenResponse {
                    token,
                    expires_in_secs: ttl.as_secs(),
                    ecdh: WirePartial::encode(&mine),
                },
            ),
            attest: false,
        }
    }

    /// Another share of a wallet key, approved by one it has: work out the runtime's half and
    /// keep it. Nothing else of the tenant's is read or changed, and its pool need not be open.
    async fn add_share(&self, body: &[u8], certificate: &[u8; 32]) -> AuthResponse {
        let Ok(request) = serde_json::from_slice::<AddShareRequest>(body) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed request");
        };
        let Some(ticket) = decode_ticket(&request.challenge_id) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed challenge id");
        };
        let Some(group_key) = hex_array::<33>(&request.group_key).filter(|k| k[0] == 0x02) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed group key");
        };
        let Some(wallet) = hex_array::<32>(&request.wallet) else {
            return refuse(
                hyper::StatusCode::BAD_REQUEST,
                "malformed wallet identifier",
            );
        };
        let Some((share, new)) = hex_array::<33>(&request.share)
            .and_then(|b| point::deserialize_compressed(&b).ok().map(|p| (b, p)))
        else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed share");
        };
        let Some((offset, d)) = hex_array::<32>(&request.offset)
            .map(Zeroizing::new)
            .and_then(|b| scalar_from_bytes_allow_zero(&b).ok().map(|d| (b, d)))
        else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed offset");
        };
        let Some(signature) = hex_array::<64>(&request.signature) else {
            return refuse(hyper::StatusCode::BAD_REQUEST, "malformed signature");
        };

        let tenant = tenant_of(&group_key);
        let scope = InteractionScope::new("POST", ADD_SHARE_PATH, None);
        if let Err(e) = self
            .challenges
            .check(&ticket, &challenge_binding(&tenant, &scope))
        {
            return self.denied(Denied::Challenge(e));
        }
        let (_, member) = match self.holder(tenant, wallet).await {
            Ok(found) => found,
            Err(refusal) => return *refusal,
        };
        let message =
            approval::add_share(&ticket, &group_key, &wallet, certificate, &share, &offset);
        if !threshold::auth::verify_schnorr_signature(&member.verifying_share, &message, &signature)
        {
            return self.denied(Denied::Signature);
        }
        // Verified, so spent, however it fares from here.
        match self.challenges.spend(&ticket) {
            Ok(()) => {}
            Err(ChallengeError::Full) => {
                return refuse(hyper::StatusCode::SERVICE_UNAVAILABLE, "try again")
            }
            Err(e) => return self.denied(Denied::Challenge(e)),
        }

        let master = match self.master().await {
            Ok(master) => master,
            Err((status, message)) => return refuse(status, message),
        };
        let key = match self.keys.get(tenant, wallet).await {
            Ok(key) => key,
            Err(e) => {
                tracing::error!(error = format!("{e:#}"), "reading a wallet key");
                return refuse(hyper::StatusCode::INTERNAL_SERVER_ERROR, "unavailable");
            }
        };
        let added = match crate::signer::dkg::add_share(&key, &new, &d) {
            Ok(added) => added,
            Err(e) => {
                tracing::info!(reason = %e, "refused a share");
                return refuse(hyper::StatusCode::BAD_REQUEST, "the share did not verify");
            }
        };
        let record = match seal_share(master, &tenant, added.secret_share()) {
            Ok(sealed) => added.share_record(sealed),
            Err(e) => {
                tracing::error!(error = format!("{e:#}"), "sealing a share");
                return refuse(hyper::StatusCode::INTERNAL_SERVER_ERROR, "unavailable");
            }
        };
        let runtime_share = hex::encode(record.signer.verifying_share);
        if let Err(e) = self.zfs.registry().add_share(tenant, record).await {
            tracing::error!(error = format!("{e:#}"), "keeping a share");
            return refuse(hyper::StatusCode::INTERNAL_SERVER_ERROR, "unavailable");
        }

        tracing::info!(tenant = %hex::encode(tenant), "added a share to a wallet key");
        AuthResponse {
            response: json(hyper::StatusCode::OK, &AddShareResponse { runtime_share }),
            attest: false,
        }
    }

    /// Whose signature to check: the tenant's record, and the holder of the share of its key that
    /// `wallet` names, the one it registered or one added since. A refusal for a tenant that is
    /// not one or is revoked, and for a share it does not have.
    async fn holder(
        &self,
        tenant: [u8; 16],
        wallet: [u8; 32],
    ) -> Result<(TenantRecord, Member), Box<AuthResponse>> {
        let registry = self.zfs.registry();
        let unavailable = |e: anyhow::Error, what: &str| {
            tracing::error!(error = format!("{e:#}"), "reading {what}");
            Box::new(refuse(
                hyper::StatusCode::INTERNAL_SERVER_ERROR,
                "unavailable",
            ))
        };
        let record = registry
            .tenant(tenant)
            .await
            .map_err(|e| unavailable(e, "a tenant record"))?
            .ok_or_else(|| Box::new(self.denied(Denied::UnknownTenant)))?;
        if registry
            .revoked(tenant)
            .await
            .map_err(|e| unavailable(e, "a revocation"))?
        {
            return Err(Box::new(self.denied(Denied::UnknownTenant)));
        }
        if record.key.wallet.identifier == wallet {
            let member = record.key.wallet;
            return Ok((record, member));
        }
        let added = registry
            .share(tenant, wallet)
            .await
            .map_err(|e| unavailable(e, "a share record"))?
            .ok_or_else(|| Box::new(self.denied(Denied::UnknownShare)))?;
        Ok((record, added.wallet))
    }

    /// Logged in full, answered in one sentence: which check failed is the runtime's business,
    /// and telling a caller would tell them which guess to refine.
    fn denied(&self, denied: Denied) -> AuthResponse {
        tracing::info!(reason = %denied, "refused a sign-in");
        refuse(denied.status(), denied.public_message())
    }

    /// Attach a verified tenant's pool with `k`, creating it the first time.
    async fn attach(
        &self,
        tenant: [u8; 16],
        place: Place,
        key: &TenantKey,
    ) -> Result<(), (hyper::StatusCode, &'static str)> {
        match self.zfs.attach(tenant, place, key).await {
            Ok(Arrival::New) => {
                tracing::info!(tenant = %hex::encode(tenant), "created a tenant's pool");
                Ok(())
            }
            Ok(Arrival::Returning) => Ok(()),
            Err(AttachError::WrongKey) => {
                // `k` came from proofs that verified, so the pool, not the client, is wrong:
                // its anchors were written under some other key.
                tracing::error!(
                    tenant = %hex::encode(tenant),
                    "a tenant's pool does not open with the key its shares derive"
                );
                Err((hyper::StatusCode::INTERNAL_SERVER_ERROR, "unavailable"))
            }
            Err(e @ AttachError::Superseded(_)) => {
                tracing::error!(tenant = %hex::encode(tenant), error = %e, "refusing a tenant");
                Err((
                    hyper::StatusCode::CONFLICT,
                    "this tenant was last served by a newer release",
                ))
            }
            Err(e) => {
                tracing::error!(tenant = %hex::encode(tenant), error = %e, "attaching a tenant");
                Err((hyper::StatusCode::INTERNAL_SERVER_ERROR, "unavailable"))
            }
        }
    }

    /// The operator master, or why it cannot be read yet.
    async fn master(&self) -> Result<&[u8; 32], (hyper::StatusCode, &'static str)> {
        self.keys.master().get().await.map_err(|e| {
            tracing::warn!(error = format!("{e:#}"), "reading the operator master");
            (
                hyper::StatusCode::SERVICE_UNAVAILABLE,
                "the operator master is not provisioned yet",
            )
        })
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn decode(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text.trim())
        .ok()
}

fn decode_ticket(text: &str) -> Option<[u8; TICKET_LEN]> {
    decode(text).and_then(|b| <[u8; TICKET_LEN]>::try_from(b.as_slice()).ok())
}

/// What a registration ticket is for: the wallet's round one, as sent, hashed.
fn registration_binding(round1_package: &str) -> Vec<u8> {
    [
        REGISTRATION_BINDING,
        Sha256::digest(round1_package.as_bytes()).as_slice(),
    ]
    .concat()
}

/// What a sign-in ticket is for: the tenant and the interaction, each field length-prefixed as
/// the approval message does it, the query `0x00` when absent and `0x01 ‖ query` when present.
fn challenge_binding(tenant: &[u8; 16], scope: &InteractionScope) -> Vec<u8> {
    let mut binding = Vec::with_capacity(64 + scope.method.len() + scope.path.len());
    binding.extend_from_slice(CHALLENGE_BINDING);
    binding.extend_from_slice(tenant);
    for field in [scope.method.as_str(), scope.path.as_str()] {
        binding.extend_from_slice(&(field.len() as u32).to_be_bytes());
        binding.extend_from_slice(field.as_bytes());
    }
    match &scope.query {
        None => binding.push(0),
        Some(q) => {
            binding.push(1);
            binding.extend_from_slice(q.as_bytes());
        }
    }
    binding
}

fn hex_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    hex::decode(text.trim())
        .ok()
        .and_then(|b| <[u8; N]>::try_from(b).ok())
}

fn body_of(bytes: Vec<u8>) -> Body {
    use http_body_util::BodyExt;
    http_body_util::Full::new(Bytes::from(bytes))
        .map_err(|e: std::convert::Infallible| match e {})
        .boxed_unsync()
}

fn json<T: Serialize>(status: hyper::StatusCode, value: &T) -> hyper::Response<Body> {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    hyper::Response::builder()
        .status(status)
        .header("content-type", "application/json")
        // Tokens and registrations are single-use and short-lived; a cache that replayed one
        // would be handing out a used one.
        .header("cache-control", "no-store")
        .body(body_of(bytes))
        .expect("response is well formed")
}

/// An unattested refusal.
fn refuse(status: hyper::StatusCode, detail: &str) -> AuthResponse {
    AuthResponse {
        response: json(status, &serde_json::json!({ "error": detail })),
        attest: false,
    }
}

#[cfg(test)]
mod tests;
