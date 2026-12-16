//! A value kept only as KMS ciphertext in an SSM parameter, under a key whose policy releases it
//! to approved releases alone: `Decrypt` needs a recipient attestation naming an approved PCR0 and
//! PCR16, and KMS encrypts its answer to a key only this process holds. The parent's role reads
//! the ciphertext and can do nothing with it.
//!
//! The operator master ([`super::OperatorMaster`]) and each guest secret
//! ([`super::read_guest_secrets`]) are read this way. What comes back is checked by the caller
//! against a SHA-256 the image names, so a parent cannot hand over ciphertext of its own.

use anyhow::{Context, Result};
use aws_sdk_kms::primitives::Blob;
use base64::Engine as _;
use nitro_nsm::Nsm;
use zeroize::Zeroizing;

/// `parameter`'s ciphertext, decrypted by KMS for this enclave alone. `what` names the value in
/// errors.
pub(super) async fn read(
    nsm: &dyn Nsm,
    kms: &aws_sdk_kms::Client,
    ssm: &aws_sdk_ssm::Client,
    parameter: &str,
    what: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let out = ssm
        .get_parameter()
        .name(parameter)
        .send()
        .await
        .with_context(|| format!("reading SSM parameter {parameter}"))?;
    let encoded = out
        .parameter()
        .and_then(|p| p.value())
        .with_context(|| format!("SSM parameter {parameter} has no value"))?;
    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .with_context(|| format!("SSM parameter {parameter} is not base64"))?;
    let (key, recipient) = super::kms::recipient(nsm)?;
    let response = kms
        .decrypt()
        .ciphertext_blob(Blob::new(ciphertext))
        .recipient(recipient)
        .send()
        .await
        .with_context(|| format!("KMS Decrypt of {what} with a Nitro recipient"))?;
    let for_recipient = response.ciphertext_for_recipient().with_context(|| {
        format!(
            "KMS returned no CiphertextForRecipient for {what}. The request reached KMS without \
             a recipient attestation, which would have put it in the clear."
        )
    })?;
    key.unwrap_ciphertext(for_recipient.as_ref())
}
