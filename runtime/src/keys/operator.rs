//! The operator master: the 32 bytes each tenant's cosigner polynomial is derived from, and the
//! runtime's share of each wallet key is sealed under.
//!
//! The operator makes it once, keeps an offline copy, and stores it only as KMS ciphertext in an
//! SSM parameter, under a key whose policy releases it to approved releases alone: `Decrypt` needs
//! a recipient attestation naming an approved PCR0 and PCR16, and KMS encrypts its answer to a key
//! only this process holds. The parent's role reads the ciphertext and can do nothing with it.
//!
//! What KMS returns is checked against the master's SHA-256, a setting measured into PCR0.
//! Without that check, a parent could hand over ciphertext of a master of its own, under a key it
//! controls, and new wallets' runtime shares would come from a value it knows.
//!
//! The runtime reads it the first time a registration or a sign-in needs it, then keeps it in
//! memory. Until it is there, those are answered as unavailable and the read is tried again on the
//! next one.
//!
//! What holding it gives, with the roots bucket: the runtime's share of every wallet key
//! ([`crate::signer`]). That share is the operator's, and it signs nothing and opens no pool
//! alone — both need the owner's share too. Every release reads the same master, so nothing
//! moves between releases; and it must never be lost or changed, since every runtime share is
//! sealed under it.

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use aws_sdk_kms::primitives::Blob;
use base64::Engine as _;
use nitro_nsm::Nsm;
use tokio::sync::OnceCell;
use zeroize::Zeroizing;

pub struct OperatorMaster {
    /// Where it is read from. `None` for a master fixed by configuration.
    sealed: Option<Sealed>,
    value: OnceCell<Zeroizing<[u8; 32]>>,
}

/// The master as KMS ciphertext in SSM, and what it must hash to.
struct Sealed {
    nsm: Arc<dyn Nsm>,
    kms: aws_sdk_kms::Client,
    ssm: aws_sdk_ssm::Client,
    parameter: String,
    sha256: [u8; 32],
}

impl OperatorMaster {
    pub(super) fn sealed(
        nsm: Arc<dyn Nsm>,
        kms: aws_sdk_kms::Client,
        ssm: aws_sdk_ssm::Client,
        parameter: String,
        sha256: [u8; 32],
    ) -> Self {
        OperatorMaster {
            sealed: Some(Sealed {
                nsm,
                kms,
                ssm,
                parameter,
                sha256,
            }),
            value: OnceCell::new(),
        }
    }

    /// A master from configuration, for the emulator and the tests.
    #[cfg(any(test, feature = "testing"))]
    pub fn fixed(master: [u8; 32]) -> Self {
        OperatorMaster {
            sealed: None,
            value: OnceCell::new_with(Some(Zeroizing::new(master))),
        }
    }

    /// The master, read on first use and kept. An error means it is not there yet, or could not
    /// be read; the next call tries again.
    pub async fn get(&self) -> Result<&[u8; 32]> {
        let value = self
            .value
            .get_or_try_init(|| async {
                let sealed = self
                    .sealed
                    .as_ref()
                    .context("a fixed operator master is always set")?;
                checked(&sealed.decrypt().await?, &sealed.sha256, &sealed.parameter)
            })
            .await?;
        Ok(value)
    }
}

impl Sealed {
    /// The parameter's ciphertext, decrypted by KMS for this enclave alone.
    async fn decrypt(&self) -> Result<Zeroizing<Vec<u8>>> {
        let out = self
            .ssm
            .get_parameter()
            .name(&self.parameter)
            .send()
            .await
            .with_context(|| format!("reading SSM parameter {}", self.parameter))?;
        let encoded = out
            .parameter()
            .and_then(|p| p.value())
            .with_context(|| format!("SSM parameter {} has no value", self.parameter))?;
        let ciphertext = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .with_context(|| format!("SSM parameter {} is not base64", self.parameter))?;
        let (key, recipient) = super::kms::recipient(self.nsm.as_ref())?;
        let response = self
            .kms
            .decrypt()
            .ciphertext_blob(Blob::new(ciphertext))
            .recipient(recipient)
            .send()
            .await
            .context("KMS Decrypt of the operator master with a Nitro recipient")?;
        let for_recipient = response.ciphertext_for_recipient().context(
            "KMS returned no CiphertextForRecipient for the operator master. The request reached \
             KMS without a recipient attestation, which would have put the master in the clear.",
        )?;
        key.unwrap_ciphertext(for_recipient.as_ref())
    }
}

/// The decrypted master, if it is 64 hex characters that hash to what this image names.
fn checked(plaintext: &[u8], sha256: &[u8; 32], parameter: &str) -> Result<Zeroizing<[u8; 32]>> {
    let text = std::str::from_utf8(plaintext)
        .context("the operator master KMS released is not 64 hex characters")?;
    let master = parse(text)?;
    if nitro_attestation::sha256(&master[..]) != *sha256 {
        bail!(
            "the operator master in {parameter} does not hash to ENCLAVE_OPERATOR_MASTER_SHA256. \
             Refused: wallet keys made with it would come from a master this image does not name."
        );
    }
    Ok(master)
}

/// 64 hex characters.
pub(super) fn parse(hex: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(hex.trim(), &mut out[..])
        .context("the operator master must be 64 hex characters")?;
    Ok(out)
}

impl std::fmt::Debug for OperatorMaster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorMaster")
            .field("parameter", &self.sealed.as_ref().map(|s| &s.parameter))
            .field("read", &self.value.initialized())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_master_is_64_hex_characters() {
        assert_eq!(*parse(&"ab".repeat(32)).unwrap(), [0xab; 32]);
        assert_eq!(*parse(&format!(" {}\n", "01".repeat(32))).unwrap(), [1; 32]);
        assert!(parse(&"ab".repeat(31)).is_err());
        assert!(parse(&"zz".repeat(32)).is_err());
    }

    #[tokio::test]
    async fn a_fixed_master_needs_no_read() {
        let master = OperatorMaster::fixed([7; 32]);
        assert_eq!(master.get().await.unwrap(), &[7; 32]);
    }

    #[test]
    fn only_the_master_the_image_names_is_taken() {
        let text = "07".repeat(32);
        let named = nitro_attestation::sha256(&[7; 32]);
        assert_eq!(*checked(text.as_bytes(), &named, "/p").unwrap(), [7; 32]);

        let err = checked("08".repeat(32).as_bytes(), &named, "/p").unwrap_err();
        assert!(
            err.to_string().contains("ENCLAVE_OPERATOR_MASTER_SHA256"),
            "{err}"
        );
        assert!(checked(&[0xff; 64], &named, "/p").is_err());
    }

    /// The read through SSM and KMS, against answers replayed in order.
    mod sealed {
        use super::*;
        use aws_sdk_kms::config::{BehaviorVersion, Credentials, Region};
        use aws_smithy_http_client::test_util::{ReplayEvent, StaticReplayClient};
        use aws_smithy_types::body::SdkBody;
        use nitro_nsm::fake::FakeNsm;
        use serde_json::json;

        fn answer(service: &str, body: serde_json::Value) -> ReplayEvent {
            ReplayEvent::new(
                http::Request::builder()
                    .uri(format!("https://{service}.us-east-1.amazonaws.com/"))
                    .body(SdkBody::empty())
                    .unwrap(),
                http::Response::builder()
                    .status(200)
                    .header("content-type", "application/x-amz-json-1.1")
                    .body(SdkBody::from(body.to_string()))
                    .unwrap(),
            )
        }

        /// A master whose KMS answers `decrypted`.
        fn master(decrypted: serde_json::Value) -> (OperatorMaster, StaticReplayClient) {
            let ssm = StaticReplayClient::new(vec![answer(
                "ssm",
                json!({ "Parameter": { "Name": "/p", "Type": "String", "Value": "Y2lwaGVy" } }),
            )]);
            let kms = StaticReplayClient::new(vec![answer("kms", decrypted)]);
            let master = OperatorMaster::sealed(
                Arc::new(FakeNsm::new()),
                aws_sdk_kms::Client::from_conf(
                    aws_sdk_kms::Config::builder()
                        .behavior_version(BehaviorVersion::latest())
                        .region(Region::new("us-east-1"))
                        .credentials_provider(Credentials::for_tests())
                        .http_client(kms.clone())
                        .build(),
                ),
                aws_sdk_ssm::Client::from_conf(
                    aws_sdk_ssm::Config::builder()
                        .behavior_version(aws_sdk_ssm::config::BehaviorVersion::latest())
                        .region(aws_sdk_ssm::config::Region::new("us-east-1"))
                        .credentials_provider(Credentials::for_tests())
                        .http_client(ssm)
                        .build(),
                ),
                "/p".into(),
                nitro_attestation::sha256(&[7; 32]),
            );
            (master, kms)
        }

        /// The parameter's bytes go to KMS with an attestation, and an answer in the clear is
        /// refused rather than used.
        #[tokio::test]
        async fn kms_must_answer_to_the_enclave_alone() {
            let (master, kms) = master(json!({
                "KeyId": "k",
                "Plaintext": base64::engine::general_purpose::STANDARD.encode("07".repeat(32)),
            }));
            let err = master.get().await.unwrap_err();
            assert!(err.to_string().contains("CiphertextForRecipient"), "{err}");

            let request = kms.actual_requests().next().unwrap();
            let body: serde_json::Value =
                serde_json::from_slice(request.body().bytes().unwrap()).unwrap();
            assert_eq!(body["CiphertextBlob"], "Y2lwaGVy");
            assert_eq!(
                body["Recipient"]["KeyEncryptionAlgorithm"],
                "RSAES_OAEP_SHA_256"
            );
            assert!(body["Recipient"]["AttestationDocument"].is_string());
        }
    }
}
