//! What turns "some enclave signed this" into "the enclave I pinned is on the other end of this
//! connection, now".

use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256, Sha384};

use crate::document::{verify, AttestationDocument};
use crate::error::{Error, Result};

/// The first register the runtime measures a guest into: the one, for an enclave with one guest.
pub const PCR_GUEST: u32 = 16;

/// The last. The guests fill them in the order of their hashes.
const PCR_GUEST_LAST: u32 = 31;

/// What a client pins. The same values `wallet-client` and `nitro-attest` take.
#[derive(Debug, Clone)]
pub struct Pins {
    /// DER or PEM of the root the chain must reach. [`crate::AWS_NITRO_ROOT_G1_PEM`] in
    /// production; a dev enclave mints a fresh one each boot.
    pub trust_root: Vec<u8>,
    /// The runtime image, 48 bytes.
    pub pcr0: Vec<u8>,
    /// What every guest the enclave runs measures to, 48 bytes each, in any order — see
    /// [`guest_pcr`]. An enclave that runs another one, or not all of these, is refused.
    ///
    /// An identity only together with PCR0: the runtime is what writes these registers, so PCR0 is
    /// what says it was this runtime.
    pub guests: Vec<Vec<u8>>,
    /// How old a document may be. It is fetched live, on the response it attests.
    pub max_age: Duration,
}

/// A connection, verified.
#[derive(Debug, Clone)]
pub struct Attested {
    pub document: AttestationDocument,
    /// SHA-256 of the leaf certificate the document is bound to — equal, by the time this exists,
    /// to the one the connection served. Later connections compare against it rather than being
    /// attested again: the runtime attaches documents only to `register/options` and
    /// `request/options`.
    pub certificate_sha256: [u8; 32],
    /// SHA-256 of the guest component the enclave is serving.
    pub guest_sha256: [u8; 32],
}

/// Verify an attestation document against [`Pins`] and the connection it arrived on.
///
/// `served_certificate` is the DER of the leaf certificate **this TLS connection presented** —
/// read from the socket, not from anything the server said. `nonce` is what the client sent in
/// `x-enclave-nonce`, decoded.
///
/// Checks, in order: the signature and chain to the pinned root; PCR0 and the guests' registers;
/// the nonce; the age; that `user_data` is the runtime's 68-byte layout; that its certificate hash
/// is the served certificate's; and that its guest hash is of one of those guests.
pub fn verify_connection(
    cose: &[u8],
    pins: &Pins,
    served_certificate: &[u8],
    nonce: &[u8],
    now: SystemTime,
) -> Result<Attested> {
    let document = verify(cose, &pins.trust_root, now)?;
    check_pcrs(&document, pins)?;

    match &document.nonce {
        None => return Err(Error::NonceMissing),
        Some(got) if got != nonce => {
            return Err(Error::NonceMismatch { got: hex::encode(got), sent: hex::encode(nonce) })
        }
        Some(_) => {}
    }

    check_age(&document, pins, now)?;

    let hashes = AttestationHashes::parse(
        document
            .user_data
            .as_deref()
            .ok_or_else(|| Error::UserData("the document carries none".into()))?,
    )?;

    let served: [u8; 32] = Sha256::digest(served_certificate).into();
    if hashes.tls_certificate != served {
        return Err(Error::CertificateMismatch {
            bound: hex::encode(hashes.tls_certificate),
            served: hex::encode(served),
        });
    }

    // The runtime puts sha256(component) of the guest that answers in user_data, and extended that
    // guest's register with the same value. The registers already matched the pins; this says the
    // user_data describes one of those guests.
    let answering = pcr_after_one_extend(&hashes.guest);
    if !guest_registers(&document).any(|(_, pcr)| pcr.as_slice() == answering) {
        return Err(Error::GuestMismatch { guest: hex::encode(hashes.guest) });
    }

    Ok(Attested {
        document,
        certificate_sha256: hashes.tls_certificate,
        guest_sha256: hashes.guest,
    })
}

/// The registers of the guests the enclave runs.
fn guest_registers(document: &AttestationDocument) -> impl Iterator<Item = (&u32, &Vec<u8>)> {
    document.pcrs.range(PCR_GUEST..=PCR_GUEST_LAST)
}

/// This runtime, running these guests and no others.
pub(crate) fn check_pcrs(document: &AttestationDocument, pins: &Pins) -> Result<()> {
    let pcr0 = document.pcr(0).ok_or(Error::PcrMissing(0))?;
    if pcr0 != pins.pcr0.as_slice() {
        return Err(Error::PcrMismatch {
            index: 0,
            got: hex::encode(pcr0),
            expected: hex::encode(&pins.pcr0),
        });
    }
    document.pcr(PCR_GUEST).ok_or(Error::PcrMissing(PCR_GUEST))?;
    let mut pinned: Vec<&Vec<u8>> = pins.guests.iter().collect();
    for (index, got) in guest_registers(document) {
        let Some(found) = pinned.iter().position(|pcr| *pcr == got) else {
            return Err(Error::UnpinnedGuest { index: *index, got: hex::encode(got) });
        };
        pinned.swap_remove(found);
    }
    match pinned.first() {
        Some(pcr) => Err(Error::MissingGuest { expected: hex::encode(pcr) }),
        None => Ok(()),
    }
}

/// No older than the pins allow. A document stamped in the future counts its distance as age.
pub(crate) fn check_age(document: &AttestationDocument, pins: &Pins, now: SystemTime) -> Result<()> {
    let age = now
        .duration_since(document.timestamp())
        .unwrap_or_else(|e| e.duration());
    if age > pins.max_age {
        return Err(Error::Stale { age_secs: age.as_secs(), max_age_secs: pins.max_age.as_secs() });
    }
    Ok(())
}

/// The runtime's `user_data`:
///
/// ```text
///   0x12 0x20 ‖ sha256(tls leaf DER) ‖ 0x12 0x20 ‖ sha256(guest component)
///     │    └── length, 32 bytes
///     └── multihash code for sha2-256
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationHashes {
    pub tls_certificate: [u8; 32],
    pub guest: [u8; 32],
}

const MULTIHASH_SHA256: [u8; 2] = [0x12, 0x20];
pub const ATTESTATION_HASHES_LEN: usize = 2 * (2 + 32);

impl AttestationHashes {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ATTESTATION_HASHES_LEN {
            return Err(Error::UserData(format!(
                "{} bytes, not the {ATTESTATION_HASHES_LEN} of two multihash SHA-256 digests",
                bytes.len()
            )));
        }
        if bytes[0..2] != MULTIHASH_SHA256 || bytes[34..36] != MULTIHASH_SHA256 {
            return Err(Error::UserData("a digest is not multihash sha2-256".into()));
        }
        let mut hashes = AttestationHashes { tls_certificate: [0; 32], guest: [0; 32] };
        hashes.tls_certificate.copy_from_slice(&bytes[2..34]);
        hashes.guest.copy_from_slice(&bytes[36..68]);
        Ok(hashes)
    }
}

/// What a register holds after exactly one extension with `data` from zero: `SHA384(0⁴⁸ ‖ data)`.
pub fn pcr_after_one_extend(data: &[u8]) -> [u8; 48] {
    Sha384::new().chain_update([0u8; 48]).chain_update(data).finalize().into()
}

/// What the guest `component` measures to, whichever register it is in — what
/// `nitro-attest --measure` prints.
pub fn guest_pcr(component: &[u8]) -> [u8; 48] {
    pcr_after_one_extend(&Sha256::digest(component))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(pcrs: &[(u32, u8)]) -> AttestationDocument {
        AttestationDocument {
            module_id: String::new(),
            timestamp_ms: 0,
            digest: "SHA384".into(),
            pcrs: pcrs.iter().map(|(index, byte)| (*index, vec![*byte; 48])).collect(),
            certificate: vec![],
            cabundle: vec![],
            public_key: None,
            user_data: None,
            nonce: None,
        }
    }

    /// The guests that are pinned are the guests that run, in any order: not one more, one fewer or
    /// another one.
    #[test]
    fn exactly_the_pinned_guests_are_accepted() {
        let check = |guests: &[(u32, u8)], pinned: &[u8]| {
            let pins = Pins {
                trust_root: vec![],
                pcr0: vec![1; 48],
                guests: pinned.iter().map(|byte| vec![*byte; 48]).collect(),
                max_age: Duration::ZERO,
            };
            check_pcrs(&document(&[&[(0, 1), (1, 9), (2, 9)], guests].concat()), &pins)
        };

        check(&[(16, 2)], &[2]).unwrap();
        check(&[(16, 2), (17, 3), (18, 4)], &[4, 2, 3]).unwrap();

        for (guests, pinned, unpinned) in [
            (&[(16, 2)][..], &[][..], 16),
            (&[(16, 2)], &[3], 16),
            (&[(16, 2), (17, 3)], &[2], 17),
            (&[(16, 2), (17, 3)], &[3], 16),
            (&[(16, 2), (17, 3)], &[2, 2], 17),
            (&[(16, 2), (31, 4)], &[2], 31),
        ] {
            let err = check(guests, pinned).unwrap_err();
            assert!(
                matches!(err, Error::UnpinnedGuest { index, .. } if index == unpinned),
                "{guests:?} {pinned:?}: {err}"
            );
        }
        let err = check(&[(16, 2)], &[2, 3]).unwrap_err();
        assert!(matches!(err, Error::MissingGuest { .. }), "{err}");
        let err = check(&[], &[]).unwrap_err();
        assert!(matches!(err, Error::PcrMissing(16)), "{err}");
    }
}
