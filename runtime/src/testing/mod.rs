//! A whole enclave, in process, for people writing guests.
//!
//! The runtime's own integration tests each stood up their own listener, their
//! own signing NSM and their own hand-rolled HTTPS client. That was tolerable
//! while the only guests lived in this repository. It is not tolerable as the
//! way a *separate* project — one whose component this runtime will actually
//! serve — finds out whether its guest works, because it would have to
//! reimplement all of it before writing a single assertion.
//!
//! So this is that harness, exported:
//!
//! ```no_run
//! # async fn f() -> anyhow::Result<()> {
//! use enclave_runtime::testing::Enclave;
//!
//! let enclave = Enclave::builder(std::fs::read("guest.wasm")?)
//!     .background_tasks()
//!     .notify()
//!     .start()
//!     .await?;
//!
//! let alice = enclave.enrol().await?;
//! let (status, body) = enclave.signed(&alice, "POST", "/sign", "payload").await?;
//! # Ok(()) }
//! ```
//!
//! Everything below the guest is real: a real TLS handshake, a real registration
//! (the wallet key's DKG, and the tenant's pool made under the key it derives),
//! real signed sign-ins and interaction tokens scoped to one route, real tenant
//! isolation, and attestation documents that verify against a chain this harness
//! mints.
//!
//! # What it is not
//!
//! **The NSM is a test chain, not hardware.** Documents from here verify only
//! against [`Enclave::trust_root`], which nothing outside this process has any
//! reason to trust. A client that accepts them under production settings has a
//! bug this harness cannot find.
//!
//! **PCR0 is a constant**, not a measurement of a real image, and the master
//! key is static rather than released by KMS against an attestation. Those two
//! are the whole of what an enclave buys, and neither is exercised here — the
//! QEMU harness in `tests/qemu/` covers as much of them as an emulator
//! can, and real hardware covers the rest.
//!
//! Behind the `testing` feature, like [`crate::auth::client`], because it signs
//! approvals and attestations. Nothing here may reach an image.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::auth::client::{Client, Registering};
use crate::guest::Guest;
use crate::store::backend::Backend;

mod cosign;
mod nsm;
mod stub;

pub use cosign::CosigningNsm;
pub use nsm::SigningNsm;

/// The domain this harness's certificate names.
pub const DOMAIN: &str = "enclave.test";

/// The operator master this harness derives wallet keys from.
pub const OPERATOR_MASTER: [u8; 32] = [7; 32];

/// What `SigningNsm` reports as PCR0. A constant, and honest about it: nothing
/// measured this.
pub const PCR0: [u8; 48] = [0x5a; 48];

/// One wake signal the guest raised, as it reached the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wake {
    pub category: String,
    pub reference: Option<String>,
    pub token: String,
}

/// A registered wallet, ready to sign for requests.
pub struct Credential {
    client: Client,
    tenant: String,
}

impl Credential {
    /// The tenant this wallet's key names, hex encoded.
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    /// The wallet's side of its key, for signing alongside the runtime.
    pub fn client(&self) -> &Client {
        &self.client
    }
}

/// How to build one.
pub struct EnclaveBuilder {
    guest: Vec<u8>,
    background_tasks: bool,
    notify: bool,
    telemetry: crate::telemetry::Telemetry,
    guests: Vec<Guest>,
    tick_every: Option<Duration>,
    key_value: Option<Arc<dyn Backend>>,
    request_timeout: Duration,
}

impl EnclaveBuilder {
    /// Let the guest schedule durable work. Requires a `run-task` export.
    pub fn background_tasks(mut self) -> Self {
        self.background_tasks = true;
        self
    }

    /// Let the guest enrol devices and raise wake signals.
    ///
    /// The harness stands up a stub in place of the push service and records
    /// what the runtime sent — see [`Enclave::wakes`]. The transport, the SigV4
    /// signature, the probe and the result handling are the real ones; only the
    /// far end is not AWS.
    pub fn notify(mut self) -> Self {
        self.notify = true;
        self
    }

    /// Ship guest spans and metrics through `telemetry` — typically a [`crate::telemetry::Tracer`]
    /// and [`crate::telemetry::Metrics`] over in-memory destinations, so a test can see what a
    /// guest reported without AWS.
    pub fn telemetry(mut self, telemetry: crate::telemetry::Telemetry) -> Self {
        self.telemetry = telemetry;
        self
    }

    /// Run another guest in the same enclave.
    pub fn guest(mut self, guest: Guest) -> Self {
        self.guests.push(guest);
        self
    }

    /// Have a guest's `tick` come this often, instead of every minute.
    pub fn tick_every(mut self, every: Duration) -> Self {
        self.tick_every = Some(every);
        self
    }

    /// Keep what guests put in the KV store in `bucket`. Another enclave started on the same one
    /// reads it, as the next release would: the harness's operator master is always the same.
    pub fn key_value(mut self, bucket: Arc<dyn Backend>) -> Self {
        self.key_value = Some(bucket);
        self
    }

    /// How long a request has to produce its response head. 30 seconds unless told.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    pub async fn start(self) -> Result<Enclave> {
        Enclave::start(self).await
    }
}

/// A running enclave.
pub struct Enclave {
    addr: SocketAddr,
    nsm: Arc<SigningNsm>,
    /// What each guest measured to, PCR16 onward.
    guests: Vec<[u8; 48]>,
    push: Option<Arc<stub::Push>>,
    server: tokio::task::JoinHandle<Result<()>>,
    /// The SHA-256 of the certificate it serves: what a client's signatures bind.
    certificate: [u8; 32],
}

impl Enclave {
    pub fn builder(guest: impl Into<Vec<u8>>) -> EnclaveBuilder {
        EnclaveBuilder {
            guest: guest.into(),
            background_tasks: false,
            notify: false,
            telemetry: Default::default(),
            guests: Vec::new(),
            tick_every: None,
            key_value: None,
            request_timeout: Duration::from_secs(30),
        }
    }

    async fn start(builder: EnclaveBuilder) -> Result<Enclave> {
        use crate::{
            AuthEndpoints, Gate, GuestEnvironment, HostClock, PoolLimits, ServeConfig, Tenancy,
            TlsIdentity,
        };

        // A directory standing in for the pool: the harness runs without root
        // and without ZFS. What ZFS itself does is the emulator's to prove.
        let fs = crate::store::zfs::Zfs::scratch().await;

        let nsm = Arc::new(SigningNsm::new()?);
        // As `main` does, before anything could attest: the documents this
        // enclave produces carry PCR16 because the guest was measured into it.
        let mut guests = builder.guests;
        guests.push(Guest::new(builder.guest)?);
        let guests = crate::measure_guests(nsm.as_ref(), guests).context("measuring the guests")?;
        let measured = |guest: &Guest| nitro_attestation::guest_pcr(&guest.component);
        let measured = guests.iter().map(measured).collect();
        let (guest, others) = crate::for_users(guests)?;
        let entropy: Arc<dyn nitro_nsm::Nsm> = nsm.clone();

        let keys = Arc::new(crate::signer::Keys::new(
            fs.registry().clone(),
            // A master from configuration, as the emulator has: the harness
            // reaches no SSM.
            Arc::new(crate::OperatorMaster::fixed(OPERATOR_MASTER)),
        ));
        let gate = Arc::new(Gate::new(crate::TokenStore::new(
            std::time::Duration::from_secs(60),
            crate::DEFAULT_TOKEN_CAPACITY,
        )));
        let auth = Arc::new(AuthEndpoints::new(
            gate.clone(),
            keys,
            fs.clone(),
            entropy.clone(),
            crate::auth::ChallengeStore::new(&[0x42; 32], std::time::Duration::from_secs(60), 256),
        ));

        // Detached: the collector runs as long as this environment can send,
        // which is what a harness wants. Production drains it explicitly.
        let (logs, _collector) = crate::telemetry::logs::start(Arc::new(crate::TracingLogSink));
        // As the binary does it: what the guest file carries is the guest's environment.
        let guest_env =
            GuestEnvironment::new(fs, Arc::new(HostClock), entropy, &guest.env, &[], logs)
                .context("building the guest environment")?;

        let push = if builder.notify {
            Some(stub::Push::start().await?)
        } else {
            None
        };
        let notify = match &push {
            Some(stub) => Some(stub.config()?),
            None => None,
        };

        let tls = TlsIdentity::self_signed(&[DOMAIN.to_string()])?;
        let certificate = nitro_attestation::sha256(&tls.certificate_der);
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        drop(listener);

        let attestation: Arc<dyn nitro_nsm::Nsm> = nsm.clone();
        let defaults = ServeConfig::default();
        let server = tokio::spawn(async move {
            crate::serve_component(
                &guest.component,
                guest_env,
                ServeConfig {
                    notify,
                    telemetry: builder.telemetry.clone(),
                    background_tasks: builder.background_tasks.then(Default::default),
                    addr,
                    certificate: Some(Arc::new(tls)),
                    attestation: Some(attestation),
                    request_timeout: builder.request_timeout,
                    max_interaction: std::time::Duration::from_secs(300),
                    tenancy: Some(Arc::new(Tenancy::new(PoolLimits::default()))),
                    authentication: Some((auth, gate)),
                    guests: others,
                    tick_every: builder.tick_every.unwrap_or(defaults.tick_every),
                    key_value: builder.key_value,
                },
            )
            .await
        });

        // Long enough for a debug build to compile the guests while other tests do the same. A
        // server that failed says so at once.
        for _ in 0..2400 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                return Ok(Enclave {
                    addr,
                    nsm,
                    guests: measured,
                    push,
                    server,
                    certificate,
                });
            }
            if server.is_finished() {
                server.await??;
                anyhow::bail!("the enclave stopped before it served")
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        anyhow::bail!("the harness never came up on {addr}")
    }

    /// Stop serving, as an enclave that is terminated does. Without this it serves until the test
    /// ends.
    pub async fn stop(self) {
        self.server.abort();
        let _ = self.server.await;
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("https://127.0.0.1:{}", self.addr.port())
    }

    /// The root a client must trust to verify this enclave's documents.
    ///
    /// Nothing outside this process has any reason to, which is the point: a
    /// client that verifies against its production roots will refuse these, and
    /// should.
    pub fn trust_root(&self) -> Vec<u8> {
        self.nsm.trust_root()
    }

    pub fn pcr0(&self) -> [u8; 48] {
        PCR0
    }

    /// What the guest measured to, as a key policy would pin it: with several, the first.
    pub fn pcr16(&self) -> [u8; 48] {
        self.guests[0]
    }

    /// What each guest measured to, PCR16 onward: what a client pins when there are several.
    pub fn guests(&self) -> &[[u8; 48]] {
        &self.guests
    }

    /// Every wake signal the guest raised, in order.
    ///
    /// Empty unless the builder asked for [`EnclaveBuilder::notify`].
    pub fn wakes(&self) -> Vec<Wake> {
        self.push.as_ref().map(|p| p.wakes()).unwrap_or_default()
    }

    /// Register a wallet, and with it a new tenant: the DKG in two calls, and
    /// the tenant's pool made at the end of the second.
    pub async fn enrol(&self) -> Result<Credential> {
        let registering = Registering::new();
        let (status, options) = self
            .post_json("/auth/register/options", registering.options_body())
            .await?;
        anyhow::ensure!(status == 200, "registration was refused: {options}");
        let (body, pending) = registering
            .verify_body(&options, &self.certificate)
            .map_err(anyhow::Error::msg)?;
        let (status, answer) = self.post_json("/auth/register/verify", body).await?;
        anyhow::ensure!(status == 200, "registration was refused: {answer}");
        let (client, _) = pending.finish(&answer).map_err(anyhow::Error::msg)?;
        Ok(Credential {
            tenant: hex::encode(client.tenant()),
            client,
        })
    }

    /// A signed request: a challenge for it, a signature over the challenge,
    /// then the request itself with the token that bought.
    ///
    /// Three round trips: the sign-in is a challenge and a response, and the
    /// approval names this exact method and path.
    pub async fn signed(
        &self,
        credential: &Credential,
        method: &str,
        path: &str,
        body: &str,
    ) -> Result<(u16, String)> {
        let token = self.token_for(credential, method, path).await?;
        let (status, _, body) = self
            .request(
                method,
                path,
                &[("authorization", format!("Bearer {token}"))],
                body,
            )
            .await?;
        Ok((status, body))
    }

    async fn token_for(&self, credential: &Credential, method: &str, path: &str) -> Result<String> {
        let (path_only, query) = match path.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path, None),
        };
        let client = &credential.client;
        let (status, options) = self
            .post_json(
                "/auth/request/options",
                client.options_body(method, path_only, query),
            )
            .await?;
        anyhow::ensure!(status == 200, "no challenge was issued: {options}");
        // The harness trusts the enclave it started, so it does not check the
        // challenge's attestation before it signs.
        let (body, sign_in) = client
            .verify_body(&options, method, path_only, query, &self.certificate)
            .map_err(anyhow::Error::msg)?;
        let (status, answer) = self.post_json("/auth/request/verify", body).await?;
        anyhow::ensure!(status == 200, "the sign-in was refused: {answer}");
        sign_in.finish(&answer).map_err(anyhow::Error::msg)?;
        answer["token"]
            .as_str()
            .map(str::to_string)
            .context("no token in the response")
    }

    async fn post_json(
        &self,
        path: &str,
        body: serde_json::Value,
    ) -> Result<(u16, serde_json::Value)> {
        let (status, _, text) = self
            .request(
                "POST",
                path,
                &[("content-type", "application/json".to_string())],
                &body.to_string(),
            )
            .await?;
        Ok((
            status,
            serde_json::from_str(&text).unwrap_or(serde_json::Value::Null),
        ))
    }

    /// One HTTPS request, returning status, headers and body.
    ///
    /// The certificate is accepted without checking, and that is correct here:
    /// nothing vouches for a self-signed harness certificate, and what a real
    /// client checks instead is that the attestation document names the
    /// certificate it was served — which [`Enclave::trust_root`] makes possible.
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        body: &str,
    ) -> Result<(u16, String, String)> {
        use base64::Engine as _;

        let config = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let name = rustls::pki_types::ServerName::try_from(DOMAIN)?;
        let socket = tokio::net::TcpStream::connect(self.addr).await?;
        let mut stream = connector.connect(name, socket).await?;

        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {DOMAIN}\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        // A nonce on the options calls only: their answers carry a document that quotes it.
        if crate::auth::ATTESTED_CALLS.contains(&path) {
            let mut nonce = vec![0u8; 20];
            getrandom::fill(&mut nonce).map_err(|e| anyhow::anyhow!("nonce: {e}"))?;
            request.push_str(&format!(
                "x-enclave-nonce: {}\r\n",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&nonce)
            ));
        }
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        request.push_str(body);
        stream.write_all(request.as_bytes()).await?;

        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw).await;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .context("no header terminator in the response")?;
        let head = String::from_utf8_lossy(&raw[..split]).to_string();
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .context("no status line")?
            .parse()?;
        let rest = &raw[split + 4..];
        let body = if head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            dechunk(rest)
        } else {
            rest.to_vec()
        };
        Ok((status, head, String::from_utf8_lossy(&body).to_string()))
    }
}

fn dechunk(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(end) = rest.windows(2).position(|w| w == b"\r\n") {
        let Ok(size) = usize::from_str_radix(String::from_utf8_lossy(&rest[..end]).trim(), 16)
        else {
            break;
        };
        if size == 0 {
            break;
        }
        let start = end + 2;
        if start + size > rest.len() {
            break;
        }
        out.extend_from_slice(&rest[start..start + size]);
        rest = &rest[(start + size + 2).min(rest.len())..];
    }
    out
}

#[derive(Debug)]
struct AcceptAny;

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _e: &rustls::pki_types::CertificateDer<'_>,
        _i: &[rustls::pki_types::CertificateDer<'_>],
        _s: &rustls::pki_types::ServerName<'_>,
        _o: &[u8],
        _n: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
