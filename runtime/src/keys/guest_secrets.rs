//! Secrets a deployment hands its guest. A guest's settings are measured into PCR16 from its
//! file, and that file is public, so a credential the guest needs cannot be one of them.
//!
//! Each is kept as KMS ciphertext at `/<name>/guest-secret/<NAME>` in SSM, read the way the
//! operator master is ([`super::sealed`]), and taken only if it hashes to what the image names:
//! `ENCLAVE_GUEST_SECRETS`, measured into PCR0. The runtime adds it to the guest's environment as
//! `NAME`. A parent that changed the ciphertext gets a boot that stops, never a guest holding a
//! value the image does not name.
//!
//! A secret goes to one guest. `settlement/NAME` is for the guest whose id is `settlement`, kept at
//! `/<name>/guest-secret/settlement/NAME`, and no other guest has it. `NAME` alone is for a guest
//! that has no id.

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use nitro_nsm::Nsm;

use super::MasterKeyConfig;
use crate::guest::Guest;

/// One secret the image names: whose it is, the variable it arrives in and the SHA-256 its value
/// must have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestSecret {
    /// The id of the guest it is for, or `None` for the guest without one.
    pub guest_id: Option<String>,
    pub name: String,
    sha256: [u8; 32],
}

impl std::fmt::Display for GuestSecret {
    /// As the setting names it, and as its parameter ends.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(id) = &self.guest_id {
            write!(f, "{id}/")?;
        }
        f.write_str(&self.name)
    }
}

/// `ENCLAVE_GUEST_SECRETS`: `NAME=<sha256 hex>` pairs, comma-separated, those for a guest with an id
/// as `<guest id>/NAME`; empty for none.
pub fn parse_guest_secrets(setting: &str) -> std::result::Result<Vec<GuestSecret>, String> {
    let mut secrets: Vec<GuestSecret> = Vec::new();
    for pair in setting.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (name, hash) = pair
            .split_once('=')
            .ok_or_else(|| format!("{pair:?} is not NAME=<sha256 hex>"))?;
        let (guest_id, name) = match name.split_once('/') {
            Some((id, name)) => (Some(id.to_string()), name),
            None => (None, name),
        };
        if !(name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        {
            return Err(format!("{name:?} is not a variable name"));
        }
        if secrets
            .iter()
            .any(|s| s.name == name && s.guest_id == guest_id)
        {
            return Err(format!("{name} is named twice"));
        }
        let mut sha256 = [0u8; 32];
        hex::decode_to_slice(hash.trim(), &mut sha256)
            .map_err(|_| format!("{name}'s SHA-256 must be 64 hex characters"))?;
        secrets.push(GuestSecret {
            guest_id,
            name: name.to_string(),
            sha256,
        });
    }
    Ok(secrets)
}

/// The value of each secret that is for `guest`, read from its parameter and checked against its
/// hash. With none, nothing is read.
pub async fn read_guest_secrets(
    config: &MasterKeyConfig,
    nsm: Arc<dyn Nsm>,
    secrets: &[GuestSecret],
    guest: &Guest,
) -> Result<Vec<(String, String)>> {
    let own = of(secrets, &guest.id);
    if own.is_empty() {
        return Ok(Vec::new());
    }
    let (kms, ssm) = (super::kms_client(config), super::ssm_client(config));
    read_with(nsm.as_ref(), &kms, &ssm, &config.name, &own).await
}

fn of(secrets: &[GuestSecret], guest_id: &Option<String>) -> Vec<GuestSecret> {
    let own = secrets.iter().filter(|s| s.guest_id == *guest_id);
    own.cloned().collect()
}

/// Refuse a secret for a guest that is not among `guests`: a mistake in the image, and one that
/// would otherwise leave a guest without its credential and nobody told.
pub fn check_guest_secrets(secrets: &[GuestSecret], guests: &[Guest]) -> Result<()> {
    let stray = |secret: &&GuestSecret| !guests.iter().any(|guest| guest.id == secret.guest_id);
    match secrets.iter().find(stray) {
        Some(secret) => bail!(
            "ENCLAVE_GUEST_SECRETS names {secret}, and no guest here is the one it is for: \
             `<guest id>/NAME` goes to the guest that sets that id, and `NAME` to one that sets none"
        ),
        None => Ok(()),
    }
}

async fn read_with(
    nsm: &dyn Nsm,
    kms: &aws_sdk_kms::Client,
    ssm: &aws_sdk_ssm::Client,
    name: &str,
    secrets: &[GuestSecret],
) -> Result<Vec<(String, String)>> {
    let mut values = Vec::with_capacity(secrets.len());
    for secret in secrets {
        let parameter = format!("/{name}/guest-secret/{secret}");
        let what = format!("the guest secret {secret}");
        let plaintext = super::sealed::read(nsm, kms, ssm, &parameter, &what).await?;
        values.push((secret.name.clone(), checked(secret, &plaintext)?));
    }
    Ok(values)
}

/// The value, if it is text that hashes to what the image names.
fn checked(secret: &GuestSecret, plaintext: &[u8]) -> Result<String> {
    if nitro_attestation::sha256(plaintext) != secret.sha256 {
        bail!(
            "the guest secret {} does not hash to the SHA-256 ENCLAVE_GUEST_SECRETS names for it. \
             Refused: the guest would hold a value this image does not name.",
            secret.name
        );
    }
    let text = std::str::from_utf8(plaintext)
        .with_context(|| format!("the guest secret {} is not UTF-8", secret.name))?;
    Ok(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(value: &str) -> String {
        hex::encode(nitro_attestation::sha256(value.as_bytes()))
    }

    #[test]
    fn the_setting_names_each_secret_and_its_hash() {
        assert_eq!(parse_guest_secrets("").unwrap(), vec![]);
        let two = parse_guest_secrets(&format!(" A_B={}, C={} ", hash("a"), hash("c"))).unwrap();
        assert_eq!(
            two.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            ["A_B", "C"]
        );
        assert!(parse_guest_secrets("A").is_err(), "no hash");
        assert!(
            parse_guest_secrets("A=abcd").is_err(),
            "not 64 hex characters"
        );
        assert!(parse_guest_secrets(&format!("1A={}", hash("a"))).is_err());
        assert!(parse_guest_secrets(&format!("A-B={}", hash("a"))).is_err());
        assert!(parse_guest_secrets(&format!("A={0},A={0}", hash("a"))).is_err());
    }

    /// One name may be two guests' secret: each is handed its own, and a secret nobody here is to
    /// have is a mistake.
    #[test]
    fn a_secret_is_for_one_guest() {
        let list = format!("KEY={0},settlement/KEY={0}", hash("a"));
        let both = parse_guest_secrets(&list).unwrap();
        assert_eq!(both[0].to_string(), "KEY");
        assert_eq!(both[1].to_string(), "settlement/KEY");
        assert_eq!(of(&both, &None), both[..1]);
        assert_eq!(of(&both, &Some("settlement".into())), both[1..]);
        assert!(of(&both, &Some("rates".into())).is_empty());

        let guest = |id: Option<&str>| Guest {
            id: id.map(str::to_string),
            component: Vec::new(),
            env: Vec::new(),
        };
        check_guest_secrets(&both, &[guest(Some("settlement")), guest(None)]).unwrap();
        for (guests, stray) in [
            ([guest(None), guest(Some("rates"))], "names settlement/KEY"),
            (
                [guest(Some("settlement")), guest(Some("rates"))],
                "names KEY",
            ),
        ] {
            let err = check_guest_secrets(&both, &guests).unwrap_err().to_string();
            assert!(err.contains(stray), "{err}");
        }
        assert!(parse_guest_secrets(&format!("a/K={0},a/K={0}", hash("a"))).is_err());
        assert!(parse_guest_secrets(&format!("a/b/K={}", hash("a"))).is_err());
    }

    #[test]
    fn only_the_value_the_image_names_is_taken() {
        let secret = &parse_guest_secrets(&format!("TOKEN={}", hash("right"))).unwrap()[0];
        assert_eq!(checked(secret, b"right").unwrap(), "right");
        let err = checked(secret, b"wrong").unwrap_err();
        assert!(err.to_string().contains("ENCLAVE_GUEST_SECRETS"), "{err}");
    }

    /// Against answers replayed in order: the secret's own parameter is read, and KMS answering
    /// in the clear is refused rather than used.
    #[tokio::test]
    async fn each_is_read_from_its_own_parameter_and_only_for_this_enclave() {
        use aws_sdk_kms::config::{BehaviorVersion, Credentials, Region};
        use aws_smithy_http_client::test_util::{ReplayEvent, StaticReplayClient};
        use aws_smithy_types::body::SdkBody;
        use base64::Engine as _;
        use serde_json::json;

        let answer = |service: &str, body: serde_json::Value| {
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
        };
        let ssm_replay = StaticReplayClient::new(vec![answer(
            "ssm",
            json!({ "Parameter": { "Name": "/p", "Type": "String", "Value": "Y2lwaGVy" } }),
        )]);
        let kms_replay = StaticReplayClient::new(vec![answer(
            "kms",
            json!({
                "KeyId": "k",
                "Plaintext": base64::engine::general_purpose::STANDARD.encode("right"),
            }),
        )]);
        let kms = aws_sdk_kms::Client::from_conf(
            aws_sdk_kms::Config::builder()
                .behavior_version(BehaviorVersion::latest())
                .region(Region::new("us-east-1"))
                .credentials_provider(Credentials::for_tests())
                .http_client(kms_replay)
                .build(),
        );
        let ssm = aws_sdk_ssm::Client::from_conf(
            aws_sdk_ssm::Config::builder()
                .behavior_version(aws_sdk_ssm::config::BehaviorVersion::latest())
                .region(aws_sdk_ssm::config::Region::new("us-east-1"))
                .credentials_provider(Credentials::for_tests())
                .http_client(ssm_replay.clone())
                .build(),
        );
        let secrets =
            parse_guest_secrets(&format!("CARD_BALANCE_TOKEN={}", hash("right"))).unwrap();
        let nsm = nitro_nsm::fake::FakeNsm::new();

        let err = read_with(&nsm, &kms, &ssm, "mm-vault-mainnet", &secrets)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("CiphertextForRecipient"), "{err}");
        assert!(err.to_string().contains("CARD_BALANCE_TOKEN"), "{err}");
        let request = ssm_replay.actual_requests().next().unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(request.body().bytes().unwrap()).unwrap();
        assert_eq!(
            body["Name"],
            "/mm-vault-mainnet/guest-secret/CARD_BALANCE_TOKEN"
        );
    }
}
