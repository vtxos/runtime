//! The guests: fetched from outside the image, each measured into a register of
//! its own, and locked before anything asks for a key.
//!
//! A guest used to ship inside the enclave image, which put it under PCR0 and
//! made every guest change an image rebuild. Now the image names *where* the
//! guests are — [`GUEST_PREFIX`] in the roots bucket, covered by PCR0 like the
//! rest of the image's configuration — and the runtime measures *what* it finds
//! there:
//!
//! ```text
//!   fetch ──▶ sort by sha256(component) ──▶ extend PCR16, PCR17, … ──▶ lock ──▶ boot, and KMS
//! ```
//!
//! ## Which register
//!
//! Every `.wasm` file in that folder is a guest, up to 16 of them. The one with
//! the lowest hash goes into PCR16, the next into PCR17, and so on to PCR31: the
//! order of the hashes as text, byte by byte. So the registers say which guests
//! there are and nothing else. What the files are called and which comes first
//! in the bucket are the parent's to choose, and change nothing.
//!
//! Replacing a guest can therefore move the others to other registers. What a
//! guest measures to is the same in any of them, so a client pins a set.
//!
//! ## Which guest is which
//!
//! A guest says so itself, in the file that is measured. Its settings give it a
//! guest id ([`GUEST_ID_SETTING`]), which is what other guests call it by
//! ([`crate::calls`]), where the KV store keeps its data and how the deployment
//! names its secrets. Whether users reach it is in what it exports
//! ([`for_users`]).
//!
//! The id is not the hash, which would be another one after every update: the
//! next version of a guest keeps its callers and its data.
//!
//! ## Why the object does not have to be trusted
//!
//! Whatever bytes arrive are measured before they can matter. A parent that
//! substitutes, adds or removes an object gets an enclave with other registers:
//! one a key policy pinning the approved guests releases no key to, and one a
//! client pinning those guests refuses.
//!
//! That is also why the order cannot be rearranged. A key released before the
//! lock would go to an enclave whose register could still change, and a
//! register that is never locked appears in no attestation document at all.
//!
//! ## What it does not cover
//!
//! These registers mean something only beside PCR0. The runtime does the
//! extending, so a runtime someone else wrote can put any value in them while
//! running anything; PCR0 is what says the runtime that extended them is this
//! one.
//!
//! And measuring a guest is not vetting it. An approved guest can still write
//! whatever it reads to stdout, which the runtime ships to CloudWatch. Approving
//! a guest is trusting it with the data, and nothing here changes that.

use std::sync::Arc;

use crate::store::backend::{Backend, ListBlobsInput};
use anyhow::{bail, ensure, Context, Result};
use nitro_nsm::{Nsm, MAX_GUESTS, PCR_GUEST, PCR_ZERO};

/// Larger than any guest this runtime has a use for, and the most an enclave's
/// guests may come to together.
///
/// The largest example, the SQLite guest, is about 1.3 MiB. The objects come
/// from a store the parent can write to, and memory is the one thing an enclave
/// cannot get more of once it has started.
pub const MAX_GUEST_BYTES: u64 = 64 * 1024 * 1024;

/// Where the guests are, in the roots bucket: each `.wasm` file in this folder.
pub const GUEST_PREFIX: &str = "guest/";

/// The setting that gives a guest its id: `AEGIRA_GUEST_ID=settlement`.
pub const GUEST_ID_SETTING: &str = "AEGIRA_GUEST_ID";

/// One guest: its file, and what the file says of it.
#[derive(Clone)]
pub struct Guest {
    /// What other guests call it by. `None` for a file that gives none, which
    /// nobody can call.
    pub id: Option<String>,
    pub component: Vec<u8>,
    /// What it runs with: the settings its file carries, to which the boot adds
    /// the deployment's secrets for it.
    pub env: Vec<(String, String)>,
}

impl Guest {
    pub fn new(component: Vec<u8>) -> Result<Self> {
        let env = crate::env::from_guest(&component)?;
        let id = env.iter().find(|(name, _)| name == GUEST_ID_SETTING);
        let id = id.map(|(_, id)| id.clone());
        if let Some(id) = &id {
            ensure!(
                (1..=32).contains(&id.len())
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{GUEST_ID_SETTING} is {id:?}; a guest id is 1-32 lowercase letters, digits and \
                 hyphens"
            );
        }
        Ok(Guest { id, component, env })
    }

    /// Whether it answers users' requests, which is whether it exports one of
    /// the interfaces they arrive by.
    fn answers_users(&self) -> Result<bool> {
        let exports = crate::env::sections(&self.component, EXPORT_SECTION)?;
        Ok(ANSWERS_USERS.iter().any(|name| {
            let named = |export: &[u8]| export.windows(name.len()).any(|at| at == name.as_bytes());
            exports.iter().any(|export| named(export))
        }))
    }
}

/// The section of a component that names what it exports.
const EXPORT_SECTION: u8 = 11;

const ANSWERS_USERS: [&str; 2] = ["wasi:http/incoming-handler@", "enclave:rpc/service@"];

impl std::fmt::Display for Guest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.id {
            Some(id) => write!(f, "the guest {id}"),
            None => write!(f, "the guest without a {GUEST_ID_SETTING}"),
        }
    }
}

impl std::fmt::Debug for Guest {
    /// Its id and no more: its environment holds secrets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guest")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Fetch every guest and measure it, before anything asks for a key. In the
/// order of their registers.
pub async fn load_guests(roots: &Arc<dyn Backend>, nsm: &dyn Nsm) -> Result<Vec<Guest>> {
    let listed = roots
        .list_blobs(ListBlobsInput {
            prefix: GUEST_PREFIX,
            ..Default::default()
        })
        .await
        .with_context(|| format!("listing {GUEST_PREFIX} in the roots bucket"))?;
    ensure!(
        !listed.is_truncated,
        "{GUEST_PREFIX} in the roots bucket holds more objects than one listing shows; only the \
         approved guests belong there"
    );
    let mut left = MAX_GUEST_BYTES;
    let mut guests = Vec::new();
    for key in listed.items.into_iter().map(|item| item.key) {
        // The folder itself can be an object, and a guest's notes may sit beside it.
        let name = &key[GUEST_PREFIX.len()..];
        if !name.ends_with(".wasm") || name.contains('/') {
            continue;
        }
        let component = fetch(&key, roots, left).await?;
        left -= component.len() as u64;
        let guest = Guest::new(component).with_context(|| format!("the guest {key}"))?;
        tracing::info!(key, guest_id = guest.id, "guest fetched");
        guests.push(guest);
    }
    ensure!(
        !guests.is_empty(),
        "no guest in {GUEST_PREFIX} of the roots bucket; upload the approved guest there before \
         starting the enclave"
    );
    measure_guests(nsm, guests)
}

/// Measure every guest of this enclave, each into a register of its own: the
/// one with the lowest hash into [`PCR_GUEST`], the next into the one after.
/// Returns them in that order.
pub fn measure_guests(nsm: &dyn Nsm, mut guests: Vec<Guest>) -> Result<Vec<Guest>> {
    ensure!(
        guests.len() <= MAX_GUESTS,
        "there are {} guests, and registers for {MAX_GUESTS}",
        guests.len()
    );
    guests.sort_by_cached_key(|guest| nitro_attestation::sha256(&guest.component));
    for (i, guest) in guests.iter().enumerate() {
        ensure!(
            guests[..i].iter().all(|other| other.id != guest.id),
            "{guest} is there twice; each guest needs a {GUEST_ID_SETTING} of its own"
        );
    }
    for (register, guest) in (PCR_GUEST..).zip(&guests) {
        let pcr = measure_guest(nsm, register, &guest.component)
            .with_context(|| format!("measuring {guest}"))?;
        tracing::info!(
            pcr = %hex::encode(pcr),
            guest_id = guest.id,
            sha256 = %hex::encode(nitro_attestation::sha256(&guest.component)),
            "guest measured into PCR{register} and locked"
        );
    }
    Ok(guests)
}

/// The guest users reach, and the others. It is the one that exports an
/// interface requests arrive by, `wasi:http/incoming-handler` or
/// `enclave:rpc/service`.
// ponytail: one guest answers at the enclave's address. Two would each need a part of it.
pub fn for_users(guests: Vec<Guest>) -> Result<(Guest, Vec<Guest>)> {
    let (mut answering, mut others) = (Vec::new(), Vec::new());
    for guest in guests {
        match guest.answers_users()? {
            true => answering.push(guest),
            false => others.push(guest),
        }
    }
    ensure!(
        answering.len() == 1,
        "{} of this enclave's guests export wasi:http/incoming-handler or enclave:rpc/service, \
         and users reach exactly one",
        answering.len()
    );
    Ok((answering.remove(0), others))
}

/// Read one guest, refusing anything over `limit` bytes.
async fn fetch(key: &str, roots: &Arc<dyn Backend>, limit: u64) -> Result<Vec<u8>> {
    // One byte past the limit is read and never more, so an oversized component
    // is found out without being held whole.
    let read = roots.get_blob(key, Some(0..limit + 1)).await;
    let read = read.map_err(|e| anyhow::anyhow!("reading the guest {key}: {e}"))?;
    if read.body.len() as u64 > limit {
        bail!(
            "the guest {key} is over its limit, {limit} bytes: an enclave's guests come to \
             {MAX_GUEST_BYTES} at most"
        );
    }
    if read.body.is_empty() {
        bail!("the guest {key} is empty");
    }
    Ok(read.body.to_vec())
}

/// Extend `register` with `sha256(component)` and lock it, returning the value
/// it now holds.
///
/// Each step is checked against what it should have produced, because each is a
/// place a wrong answer would otherwise pass silently into every attestation
/// this enclave makes:
///
/// 1. The register must be unlocked and zero. Anything else means something
///    measured into it first, and extending on top would attest a value no
///    client could reproduce from the component.
/// 2. Extending must produce exactly what a client computes from the
///    component, [`nitro_attestation::guest_pcr`].
/// 3. Lock it.
/// 4. The register must now read locked, with that same value — the device's
///    word for it, not the lock call's.
pub fn measure_guest(nsm: &dyn Nsm, register: u16, component: &[u8]) -> Result<[u8; 48]> {
    let before = nsm
        .describe_pcr(register)
        .with_context(|| format!("reading PCR{register} before measuring the guest"))?;
    if before.locked {
        bail!(
            "PCR{register} is already locked, so something measured into it before this runtime \
             could. Refusing to start: every attestation would carry a register that names \
             nothing this runtime loaded."
        );
    }
    if before.value != PCR_ZERO {
        bail!(
            "PCR{register} already holds {}; something extended it before the guest was \
             measured, and extending on top would attest a value no client can reproduce from \
             the component. Refusing to start.",
            hex::encode(&before.value)
        );
    }

    let expected = nitro_attestation::guest_pcr(component);
    let extended = nsm
        .extend_pcr(register, &nitro_attestation::sha256(component))
        .with_context(|| format!("extending PCR{register} with the guest's hash"))?;
    if extended != expected {
        bail!(
            "PCR{register} reads {} after extending with the guest's hash, but one extension \
             from zero gives {}. Refusing to start.",
            hex::encode(&extended),
            hex::encode(expected)
        );
    }

    nsm.lock_pcr(register)
        .with_context(|| format!("locking PCR{register}"))?;

    let after = nsm
        .describe_pcr(register)
        .with_context(|| format!("reading PCR{register} after locking it"))?;
    if !after.locked {
        bail!(
            "PCR{register} still reads unlocked after LockPCR succeeded. An unlocked register \
             appears in no attestation document, so no key policy and no client could see this \
             guest. Refusing to start."
        );
    }
    if after.value != expected {
        bail!(
            "PCR{register} changed while being locked: it reads {}, expected {}. Refusing to \
             start.",
            hex::encode(&after.value),
            hex::encode(expected)
        );
    }
    Ok(expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::backend::memory::MemoryBackend;
    use crate::store::backend::PutBlobInput;
    use nitro_nsm::fake::FakeNsm;
    use nitro_nsm::Pcr;
    use std::sync::atomic::{AtomicBool, Ordering};

    const GUEST: &[u8] = b"\0asm pretend component";

    #[test]
    fn a_guest_is_measured_into_pcr16_and_locked() {
        let nsm = FakeNsm::new();
        let measured = measure_guest(&nsm, PCR_GUEST, GUEST).expect("measured");
        assert_eq!(
            measured,
            nitro_attestation::guest_pcr(GUEST),
            "the value a client computes from the component"
        );
        let pcr = nsm.describe_pcr(PCR_GUEST).unwrap();
        assert!(pcr.locked);
        assert_eq!(pcr.value, measured.to_vec());
    }

    /// The runtime and every client compute this register with two copies of
    /// the arithmetic, on either side of a crate boundary that exists on
    /// purpose. This is what keeps them the same arithmetic.
    #[test]
    fn the_device_side_and_the_verifier_side_agree() {
        assert_eq!(PCR_GUEST as u32, nitro_attestation::PCR_GUEST);
        assert_eq!(
            PCR_GUEST as u32 + MAX_GUESTS as u32 - 1,
            nitro_attestation::PCR_GUEST_LAST
        );
        let digest = nitro_attestation::sha256(GUEST);
        let cases: [&[u8]; 4] = [b"", b"abc", &[0xff; 32], &digest];
        for data in cases {
            assert_eq!(
                nitro_nsm::pcr_extend(&PCR_ZERO, data),
                nitro_attestation::pcr_after_one_extend(data).to_vec()
            );
        }
    }

    /// Something extended the register first.
    #[test]
    fn a_register_already_extended_is_refused() {
        let nsm = FakeNsm::new();
        nsm.extend_pcr(PCR_GUEST, b"someone else").unwrap();
        let err = measure_guest(&nsm, PCR_GUEST, GUEST).unwrap_err();
        assert!(format!("{err:#}").contains("already holds"), "{err:#}");
    }

    #[test]
    fn a_register_already_locked_is_refused() {
        let nsm = FakeNsm::new();
        nsm.lock_pcr(PCR_GUEST).unwrap();
        let err = measure_guest(&nsm, PCR_GUEST, GUEST).unwrap_err();
        assert!(format!("{err:#}").contains("already locked"), "{err:#}");
    }

    /// A device that misreports, one lie at a time.
    #[derive(Debug, Default)]
    struct Misreporting {
        inner: FakeNsm,
        wrong_extend: AtomicBool,
        lock_ignored: AtomicBool,
    }

    impl Nsm for Misreporting {
        fn get_random(&self, buf: &mut [u8]) -> Result<()> {
            self.inner.get_random(buf)
        }
        fn attest(&self, request: &nitro_nsm::AttestationRequest) -> Result<Vec<u8>> {
            self.inner.attest(request)
        }
        fn describe_pcr(&self, index: u16) -> Result<Pcr> {
            self.inner.describe_pcr(index)
        }
        fn extend_pcr(&self, index: u16, data: &[u8]) -> Result<Vec<u8>> {
            let value = self.inner.extend_pcr(index, data)?;
            if self.wrong_extend.load(Ordering::SeqCst) {
                return Ok(vec![0xee; 48]);
            }
            Ok(value)
        }
        fn lock_pcr(&self, index: u16) -> Result<()> {
            if self.lock_ignored.load(Ordering::SeqCst) {
                return Ok(());
            }
            self.inner.lock_pcr(index)
        }
        fn describe(&self) -> String {
            "misreporting test NSM".into()
        }
    }

    #[test]
    fn an_extension_that_did_not_produce_the_measurement_is_refused() {
        let nsm = Misreporting::default();
        nsm.wrong_extend.store(true, Ordering::SeqCst);
        let err = measure_guest(&nsm, PCR_GUEST, GUEST).unwrap_err();
        assert!(format!("{err:#}").contains("after extending"), "{err:#}");
        assert!(
            !nsm.describe_pcr(PCR_GUEST).unwrap().locked,
            "a bad measurement was locked in"
        );
    }

    /// The lock call returning is not the device saying the register is
    /// locked. An unlocked register is in no document, so this is the
    /// difference between a guest the key policy can see and one it cannot.
    #[test]
    fn a_lock_that_did_not_take_is_refused() {
        let nsm = Misreporting::default();
        nsm.lock_ignored.store(true, Ordering::SeqCst);
        let err = measure_guest(&nsm, PCR_GUEST, GUEST).unwrap_err();
        assert!(format!("{err:#}").contains("unlocked"), "{err:#}");
    }

    /// The smallest component there is, and what may be in one.
    const EMPTY: &[u8] = b"\0asm\x0d\x00\x01\x00";

    /// A guest file: with `settings`, and exporting `exports`.
    fn file(settings: &[(&str, &str)], exports: &[&str]) -> Vec<u8> {
        let mut file = crate::env::with_settings_section(EMPTY, settings);
        for name in exports {
            // One export of the first instance, as a built component has it.
            let body = [&[1, 0, name.len() as u8], name.as_bytes(), &[5, 0, 0]].concat();
            file.extend([&[EXPORT_SECTION, body.len() as u8], &body[..]].concat());
        }
        file
    }

    fn with_id(id: &str) -> Vec<u8> {
        file(&[(GUEST_ID_SETTING, id)], &[])
    }

    async fn bucket(files: &[(&str, &[u8])]) -> Arc<dyn Backend> {
        let roots: Arc<dyn Backend> = Arc::new(MemoryBackend::new());
        for (key, body) in files {
            let put = PutBlobInput::new(*key, body.to_vec().into());
            roots.put_blob(put).await.unwrap();
        }
        roots
    }

    async fn load(files: &[(&str, &[u8])]) -> Result<(FakeNsm, Vec<Guest>)> {
        let nsm = FakeNsm::new();
        let guests = load_guests(&bucket(files).await, &nsm).await?;
        Ok((nsm, guests))
    }

    /// The registers hold the guests in the order of their hashes, whatever the
    /// parent calls the files and in whatever order the bucket lists them.
    #[tokio::test]
    async fn guests_are_measured_in_the_order_of_their_hashes() {
        let mut files = ["operator", "settlement", "rates"].map(with_id);
        files.sort_by_key(|file| hex::encode(nitro_attestation::sha256(file)));
        let [first, second, third] = &files;
        for names in [["a", "b", "c"], ["c", "a", "b"], ["b", "c", "a"]] {
            let [a, b, c] = names.map(|name| format!("guest/{name}.wasm"));
            let (nsm, guests) = load(&[(&a, third), (&b, first), (&c, second)])
                .await
                .unwrap();
            let loaded: Vec<&Vec<u8>> = guests.iter().map(|guest| &guest.component).collect();
            assert_eq!(loaded, [first, second, third]);
            for (register, file) in (16..).zip(&files) {
                let pcr = nsm.describe_pcr(register).unwrap();
                assert!(pcr.locked, "PCR{register}");
                assert_eq!(pcr.value, nitro_attestation::guest_pcr(file).to_vec());
            }
            assert!(!nsm.describe_pcr(19).unwrap().locked, "nobody is there");
        }
    }

    /// A deployment with one guest is as it was: PCR16, and no id to give.
    #[tokio::test]
    async fn a_guest_alone_is_in_pcr16() {
        let guest = file(
            &[("NODE", "regtest")],
            &["wasi:http/incoming-handler@0.2.12"],
        );
        let files: [(&str, &[u8]); 4] = [
            ("guest/", b""),
            ("guest/guest.wasm", &guest),
            ("guest/old/guest.wasm", EMPTY),
            ("guest/README.md", b"not a guest"),
        ];
        let (nsm, guests) = load(&files).await.unwrap();
        let pcr = nsm.describe_pcr(16).unwrap();
        assert_eq!(pcr.value, nitro_attestation::guest_pcr(&guest).to_vec());
        assert!(!nsm.describe_pcr(17).unwrap().locked);
        let (guest, others) = for_users(guests).unwrap();
        assert_eq!(guest.id, None);
        assert_eq!(guest.env, [("NODE".into(), "regtest".into())]);
        assert!(others.is_empty());
    }

    /// The id is in the file, so the parent can give a guest no other.
    #[test]
    fn a_guest_gives_its_own_id() {
        assert_eq!(Guest::new(EMPTY.to_vec()).unwrap().id, None);
        let guest = Guest::new(with_id("settlement-2")).unwrap();
        assert_eq!(guest.id.as_deref(), Some("settlement-2"));
        for id in ["", "Settlement", "a b", "a/b", "../a", &"x".repeat(33)] {
            let err = Guest::new(with_id(id)).unwrap_err().to_string();
            assert!(err.contains("a guest id is"), "{id:?}: {err}");
        }
    }

    /// What stops a boot: no guest, too many, one that is too large or is no
    /// component, and two that go by one id.
    #[tokio::test]
    async fn guests_that_cannot_be_told_apart_or_loaded_stop_the_boot() {
        let error = async |files: &[(&str, &[u8])]| format!("{:#}", load(files).await.unwrap_err());
        assert!(error(&[]).await.contains("no guest in guest/"));

        let twice = file(&[(GUEST_ID_SETTING, "rates"), ("V", "2")], &[]);
        let files = [
            ("guest/a.wasm", &with_id("rates")[..]),
            ("guest/b.wasm", &twice),
        ];
        let err = error(&files).await;
        assert!(err.contains("the guest rates is there twice"), "{err}");
        let files = [
            ("guest/a.wasm", EMPTY),
            ("guest/b.wasm", &file(&[("V", "2")], &[])),
        ];
        assert!(error(&files).await.contains("is there twice"));

        let err = error(&[("guest/a.wasm", b"not a component")]).await;
        assert!(err.contains("guest/a.wasm"), "{err}");

        let many: Vec<_> = (0..17).map(|i| with_id(&format!("g{i}"))).collect();
        let names: Vec<_> = (0..17).map(|i| format!("guest/{i}.wasm")).collect();
        let all = names
            .iter()
            .map(String::as_str)
            .zip(many.iter().map(Vec::as_slice));
        let all: Vec<_> = all.collect();
        let (nsm, _) = load(&all[..16]).await.unwrap();
        assert!(nsm.describe_pcr(31).unwrap().locked);
        assert!(error(&all).await.contains("registers for 16"));
    }

    /// Users reach the guest that says it answers them. None, or two, is no
    /// enclave anybody could use.
    #[test]
    fn users_reach_the_guest_that_answers_them() {
        let guest =
            |id, exports: &[&str]| Guest::new(file(&[(GUEST_ID_SETTING, id)], exports)).unwrap();
        let called = || guest("settlement", &["handle", "tick"]);
        for answers in [
            "wasi:http/incoming-handler@0.2.12",
            "enclave:rpc/service@0.1.0",
        ] {
            let guests = vec![called(), guest("operator", &["run-task", answers])];
            let (answering, others) = for_users(guests).unwrap();
            assert_eq!(answering.id.as_deref(), Some("operator"));
            assert_eq!(others.len(), 1);
            let two = vec![guest("one", &[answers]), guest("two", &[answers])];
            assert!(for_users(two).unwrap_err().to_string().contains("2 of"));
        }
        assert!(for_users(vec![called()]).is_err());
    }

    #[tokio::test]
    async fn a_guest_is_fetched_whole_or_not_at_all() {
        let roots = bucket(&[("big", &[7u8; 17]), ("empty", b"")]).await;
        let err = fetch("big", &roots, 16).await.unwrap_err();
        assert!(err.to_string().contains("limit"), "{err}");
        let whole = fetch("big", &roots, 17).await;
        assert_eq!(whole.unwrap(), [7u8; 17], "exactly at the limit is allowed");
        let err = fetch("empty", &roots, 17).await.unwrap_err();
        assert!(err.to_string().contains("empty"), "{err}");
    }
}
