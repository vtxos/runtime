//! What a client signs to approve something, in one place for both sides.
//!
//! A client signs with its share of the wallet key (BIP-340), and the runtime checks the signature
//! against that share's verifying share in the tenant's write-once record. The same 32 bytes are
//! the transcript of the ECDH partial that rides with the signature, so that proof is bound to
//! this approval and no other.
//!
//! ```text
//! m = SHA-256("aegira/approval/v1" ‖ for each field: u32-be length ‖ bytes)
//!   register: "register", registration_id, X, id_w, certificate
//!   request:  "request",  challenge_id, X, id_w, certificate, method, path, query
//!   share:    "share",    challenge_id, X, id_w, certificate, Y_n, d
//! ```
//!
//! Both ids are tickets the runtime issued (a nonce, an expiry and a MAC under the runtime's
//! per-boot key, 56 bytes), signed whole as received. Each is spent once an approval naming it
//! verifies, so a captured approval cannot be replayed; one that fails leaves the ticket for a
//! better answer within its lifetime.
//!
//! - `X` is the group key, compressed (33 bytes).
//! - `id_w` is the wallet's FROST identifier (32 bytes).
//! - `certificate` is the SHA-256 of the TLS certificate the client was served: the value its
//!   attestation document binds. It is 32 zero bytes over plain HTTP, which only tests use. This
//!   binds the approval to this enclave: a signature made on a connection to anyone else names
//!   their certificate, and is refused here, so a client may send it before it has checked
//!   anything.
//! - A query is `0x00` when there is none, and `0x01 ‖ query` when there is, so a bare `?` is not
//!   the same request as no query at all.

use sha2::{Digest, Sha256};

/// The domain tag every approval starts with.
pub const TAG: &[u8] = b"aegira/approval/v1";

/// The certificate field of an approval made over plain HTTP: tests only.
pub const NO_CERTIFICATE: [u8; 32] = [0; 32];

/// One sign-in, as the client signs it.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// The ticket `request/options` answered with, decoded, whole.
    pub challenge_id: &'a [u8],
    pub group_key: &'a [u8; 33],
    pub wallet: &'a [u8; 32],
    pub certificate: &'a [u8; 32],
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
}

/// The message a sign-in signs, and its ECDH partial's transcript.
pub fn request(r: &Request<'_>) -> [u8; 32] {
    let query = match r.query {
        None => vec![0u8],
        Some(q) => [&[1u8][..], q.as_bytes()].concat(),
    };
    message(&[
        b"request",
        r.challenge_id,
        r.group_key,
        r.wallet,
        r.certificate,
        r.method.as_bytes(),
        r.path.as_bytes(),
        &query,
    ])
}

/// The message `register/verify` signs, and its ECDH partial's transcript. `registration_id` is
/// the ticket `register/options` answered with, decoded, whole: it carries the runtime's nonce
/// and expiry, so the message needs neither.
pub fn register(
    registration_id: &[u8],
    group_key: &[u8; 33],
    wallet: &[u8; 32],
    certificate: &[u8; 32],
) -> [u8; 32] {
    message(&[b"register", registration_id, group_key, wallet, certificate])
}

/// The message that adds another share to a wallet key: `share` is the new share's public point
/// `Y_n`, `offset` is `d` ([`crate::client::second_share`]), and `wallet` is the share that
/// approves it. Both values are signed, so neither can be changed on the way.
pub fn add_share(
    challenge_id: &[u8],
    group_key: &[u8; 33],
    wallet: &[u8; 32],
    certificate: &[u8; 32],
    share: &[u8; 33],
    offset: &[u8; 32],
) -> [u8; 32] {
    message(&[
        b"share",
        challenge_id,
        group_key,
        wallet,
        certificate,
        share,
        offset,
    ])
}

fn message(fields: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(TAG);
    for field in fields {
        hash.update((field.len() as u32).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tickets are 56 bytes on the wire; the vectors use a constant one.
    const CHALLENGE: [u8; 56] = [9; 56];
    const REGISTRATION: [u8; 56] = [7; 56];

    fn sign_in<'a>(query: Option<&'a str>) -> Request<'a> {
        Request {
            challenge_id: &CHALLENGE,
            group_key: &[2; 33],
            wallet: &[1; 32],
            certificate: &NO_CERTIFICATE,
            method: "POST",
            path: "/sign",
            query,
        }
    }

    /// What a client must compute byte for byte; the vector `docs/CLIENT_INTEGRATION.md`
    /// publishes, checked against an independent SHA-256.
    #[test]
    fn the_messages_are_pinned() {
        assert_eq!(hex::encode(request(&sign_in(None))), REQUEST);
        assert_eq!(
            hex::encode(register(&REGISTRATION, &[2; 33], &[1; 32], &NO_CERTIFICATE)),
            REGISTER
        );
        assert_eq!(
            hex::encode(add_share(
                &CHALLENGE,
                &[2; 33],
                &[1; 32],
                &NO_CERTIFICATE,
                &[3; 33],
                &[4; 32]
            )),
            SHARE
        );
    }

    const REQUEST: &str = "8b72076c84cba666f06bef893928b2fa36b1a1a2b2934404e2e10e9d1ddffe70";
    const SHARE: &str = "40d98ddf57e633b8e607372195df5c11deb595c2edf11497ee07e2bdf3b81b04";
    const REGISTER: &str = "bfae038300752fe6d01b16dfd27973904dc83333cb01a2a03793630c4130c663";

    /// No query, an empty one and a real one are three different requests.
    #[test]
    fn a_query_is_part_of_what_is_signed() {
        let (none, empty, some) = (
            request(&sign_in(None)),
            request(&sign_in(Some(""))),
            request(&sign_in(Some("a=1"))),
        );
        assert_ne!(none, empty);
        assert_ne!(empty, some);
        assert_ne!(none, some);
    }

    /// Fields are length-prefixed, so moving bytes from one field into its neighbour changes
    /// the message.
    #[test]
    fn fields_cannot_bleed_into_each_other() {
        let a = Request {
            method: "POS",
            path: "T/sign",
            ..sign_in(None)
        };
        assert_ne!(request(&a), request(&sign_in(None)));
    }
}
