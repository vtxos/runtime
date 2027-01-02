//! The production key source: KMS releases the master secret only to an
//! enclave whose runtime (PCR0) and guest (PCR16) match the key policy.
//!
//! ## What this changes
//!
//! [`super::StaticKey`] takes the secret from configuration, which means the
//! parent instance had it first — and the parent is the party an enclave exists
//! to exclude. No amount of boot verification fixes that.
//!
//! Here the secret is **minted by KMS and never exists outside the enclave in
//! the clear.** The parent still proxies the HTTPS request, because the enclave
//! has no network of its own; what it cannot do is read the answer. The
//! `Recipient` parameter makes KMS encrypt its response to a public key carried
//! inside an attestation document, and omit the `Plaintext` field entirely.
//! The parent forwards bytes it has no key for.
//!
//! The enforcement is the KMS key policy, not this code:
//! `kms:RecipientAttestation:PCR0` pinned to the approved runtime image and
//! `kms:RecipientAttestation:PCR16` pinned to the approved guest mean a wrong
//! enclave — wrong in either half — does not get a refused mount; it gets **no
//! key at all**. That is the difference between an enclave checking itself and
//! something outside it doing the checking.
//!
//! What this code does check is that policy, before every use of the key: one
//! that anybody could edit, or that releases to anything but this enclave's
//! role and measurements, is refused rather than trusted ([`super::policy`]).
//!
//! Both conditions belong on `kms:GenerateDataKey`, which genesis calls, as
//! well as on `kms:Decrypt`, which every later boot calls. Leave one
//! unconditioned and anything holding the role can call it: an unconditioned
//! `GenerateDataKey` hands the parent a data key in the clear, which it can
//! plant as a new filesystem's key before an enclave ever runs genesis.
//!
//! ## One key per release
//!
//! A policy names exactly one release, register by register, and can never be edited, so
//! every release — a new guest as much as a new runtime — has a key of its own.
//! The enclave creates it, at the release's genesis, with its final policy in
//! the `CreateKey` call ([`policy::release_policy`]): nobody sets it up
//! beforehand, and it is never editable, not even for a moment. Its ARN goes
//! into the release's pointer, which is how every later boot finds it; an
//! operator finds it by its tags, `enclave-name` and `enclave-release`.
//!
//! A release's master secret protects only what that release keeps for itself
//! (its certificate, its cache of tenant keys). Tenants' data is keyed by
//! their owners, so losing a release's key loses nothing of theirs.
//!
//! ## Where the pieces live
//!
//! | | |
//! |---|---|
//! | SSM parameter `<base>/<release id>` | the KMS `CiphertextBlob`, and nothing else |
//! | roots bucket ([`SealedKey`]) | a [`KeyPointer`]: where to look, under which key, and the hash of what should be there; and the release's receipt for it |
//!
//! The pointer's own `ciphertext_sha256` catches a swapped parameter.
//!
//! ## Provenance: the receipt
//!
//! Everything [`verify_key`](KmsAttestedKey::verify_key) checks is the key *as
//! it is now*, and KMS keeps no history of a key. A key created with an open
//! policy, used to generate a data key in the clear, and only then locked with
//! exactly [`policy::release_policy`] and no grants passes every one of those
//! checks, and whoever did the first two steps knows the secret. Anyone who can
//! create keys and write the roots bucket — the parent's role among them —
//! could leave such a pointer where a release's first boot will find it, or
//! where a running release's pointer was once its Object Lock lapsed.
//!
//! So only [`mint`](MasterKeySource::mint) — after creating the key with its
//! final policy and generating the secret to an attested recipient — asks the
//! NSM for a **receipt**: an attestation document whose `user_data` is
//! `sha256(RECEIPT_DOMAIN ‖ pointer)`, over the pointer's exact bytes, and
//! checks it as `open` will. The sealed record is the pointer and its receipt
//! together, written once. Before
//! [`open`](MasterKeySource::open) acts on anything the record says, it
//! requires the receipt to verify against the pinned AWS Nitro root and to
//! carry this enclave's registers. A document with those registers comes
//! only from this release's own code running in a non-debug enclave, and that
//! code attests a pointer at one place: the end of a safe mint. Its only other
//! documents carry a recipient's public key and no `user_data`, or 68 bytes
//! binding its own TLS certificate and guest ([`crate::serve::attest`]).
//! Nothing lets a caller or the guest choose `user_data`, and nothing may: that
//! would let a caller have a receipt made for any pointer. A record without
//! a receipt (version 1, which builds before this wrote) is refused, and
//! nothing is minted in its place; the policy checks still run after.
//!
//! The receipt is a statement about an origin, not about now: its chain is
//! judged at the document's own signing time, so a release that was off for
//! longer than a leaf certificate lives (about three hours) still boots. The
//! signature, the chain and the pinned root are checked as for any document;
//! only the instant the validity windows are judged at moves. The cost: a Nitro
//! signing key is trusted for receipts after its certificate expires, so one
//! that leaked could still sign a receipt backdated into its window. It does not show
//! the record is the newest or the only one: once a record's retention lapses,
//! a host that kept an earlier genuine record of the same release can put it
//! back. That secret was still made safely, so the cost is continuity (the
//! release's cache of tenant keys), not secrecy.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::store::MasterSecret;
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use aws_sdk_kms::error::SdkError;
use aws_sdk_kms::primitives::Blob;
use aws_sdk_kms::types::{
    KeyEncryptionMechanism, KeySpec, KeyUsageType, OriginType, RecipientInfo, Tag,
};
use base64::Engine as _;
use nitro_nsm::{AttestationRequest, Nsm};
use zeroize::Zeroizing;

use super::recipient::RecipientKey;
use super::{policy, MasterKeySource, SealedKey};
use crate::boot::Pair;

/// Bytes of key material to ask KMS for: the master secret everything
/// derives from — the pool's dm-crypt key and the anchor-signing key among it.
const MASTER_SECRET_LEN: i32 = 32;

/// Version tag on the pointer record, so a future format is a clear error
/// rather than a misparse of key metadata.
const POINTER_VERSION: u64 = 1;

/// Version tag on the sealed record: the pointer and its receipt. A bare
/// pointer, version [`POINTER_VERSION`], is what builds before receipts wrote,
/// and is refused.
const SEALED_VERSION: u64 = 2;

/// What a receipt's `user_data` commits to the pointer under, so it cannot be
/// read as any other document's.
const RECEIPT_DOMAIN: &[u8] = b"vtxos/runtime/release-key-pointer/v1\0";

/// The `user_data` of a receipt for `pointer`, its exact bytes.
fn receipt_commitment(pointer: &[u8]) -> [u8; 32] {
    nitro_attestation::sha256(&[RECEIPT_DOMAIN, pointer].concat())
}

/// The sealed record: `[2, pointer, receipt]`.
fn seal(pointer: &[u8], receipt: &[u8]) -> Result<SealedKey> {
    let value = ciborium::Value::Array(vec![
        ciborium::Value::Integer(SEALED_VERSION.into()),
        ciborium::Value::Bytes(pointer.to_vec()),
        ciborium::Value::Bytes(receipt.to_vec()),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&value, &mut out).context("encoding the sealed key record")?;
    Ok(SealedKey::from_bytes(out))
}

/// The pointer's bytes and its receipt, from a sealed record. Neither is
/// checked here.
fn unseal(sealed: &SealedKey) -> Result<(Vec<u8>, Vec<u8>)> {
    const NOT_KMS: &str = "this is not a KMS key record. A blob sealed by the static development \
                           source is not one: that is the expected outcome of pointing a \
                           production build at a development store";
    let value: ciborium::Value = ciborium::from_reader(sealed.as_bytes()).context(NOT_KMS)?;
    let ciborium::Value::Array(fields) = value else {
        bail!(NOT_KMS);
    };
    let version = fields
        .first()
        .and_then(|v| v.as_integer())
        .and_then(|v| u64::try_from(v).ok())
        .context("the sealed key record has no version")?;
    if version == POINTER_VERSION {
        bail!(
            "this release's key pointer has no receipt (version {POINTER_VERSION}). Nothing \
             shows that this release's own code created its key and secret, and a key's current \
             policy cannot show it, so it is not opened, and no other is minted in its place"
        );
    }
    if version != SEALED_VERSION {
        bail!(
            "the sealed key record is version {version}, this build understands {SEALED_VERSION}"
        );
    }
    let [_, ciborium::Value::Bytes(pointer), ciborium::Value::Bytes(receipt)] = fields.as_slice()
    else {
        bail!("the sealed key record is not [version, pointer, receipt]");
    };
    Ok((pointer.clone(), receipt.clone()))
}

/// How to reach this filesystem's key, and what should be there when we do.
///
/// CBOR, because the receipt payload beside it is CBOR already. Deliberately
/// contains **no key material** — it is written to the roots bucket, which is
/// readable by anyone who can read the bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPointer {
    pub parameter: String,
    pub key_id: String,
    pub context: BTreeMap<String, String>,
    /// What the SSM parameter should hash to. Checked on every open, so a
    /// swapped parameter is a refusal rather than an unbootable filesystem
    /// with a confusing error.
    pub ciphertext_sha256: [u8; 32],
}

impl KeyPointer {
    pub(crate) fn encode(&self) -> Result<SealedKey> {
        let context: Vec<_> = self
            .context
            .iter()
            .map(|(k, v)| {
                (
                    ciborium::Value::Text(k.clone()),
                    ciborium::Value::Text(v.clone()),
                )
            })
            .collect();
        let value = ciborium::Value::Array(vec![
            ciborium::Value::Integer(POINTER_VERSION.into()),
            ciborium::Value::Text(self.parameter.clone()),
            ciborium::Value::Text(self.key_id.clone()),
            ciborium::Value::Map(context),
            ciborium::Value::Bytes(self.ciphertext_sha256.to_vec()),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&value, &mut out).context("encoding the key pointer")?;
        Ok(SealedKey::from_bytes(out))
    }

    pub(crate) fn decode(sealed: &SealedKey) -> Result<Self> {
        let value: ciborium::Value =
            ciborium::from_reader(sealed.as_bytes()).context("decoding the key pointer")?;
        let ciborium::Value::Array(fields) = value else {
            bail!("key pointer is not an array");
        };
        let [version, parameter, key_id, context, digest] = fields.as_slice() else {
            bail!("key pointer has {} fields, expected 5", fields.len());
        };

        let version = version
            .as_integer()
            .context("pointer version is not an integer")?;
        if u128::try_from(version).ok() != Some(POINTER_VERSION as u128) {
            bail!("key pointer is version {version:?}, this build understands {POINTER_VERSION}");
        }

        let text = |v: &ciborium::Value, what: &str| -> Result<String> {
            v.as_text()
                .map(str::to_string)
                .with_context(|| format!("key pointer {what} is not text"))
        };
        let ciborium::Value::Map(entries) = context else {
            bail!("key pointer encryption context is not a map");
        };
        let mut ctx = BTreeMap::new();
        for (k, v) in entries {
            ctx.insert(text(k, "context key")?, text(v, "context value")?);
        }

        let digest: [u8; 32] = digest
            .as_bytes()
            .context("key pointer digest is not bytes")?
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("key pointer digest is not 32 bytes"))?;

        Ok(KeyPointer {
            parameter: text(parameter, "parameter name")?,
            key_id: text(key_id, "key id")?,
            context: ctx,
            ciphertext_sha256: digest,
        })
    }
}

/// Everything a deployment has to say about its KMS keys.
#[derive(Debug, Clone)]
pub struct KmsKeyConfig {
    /// The deployment's name: in each release key's description and its
    /// `enclave-name` tag, which is what the role may create keys with.
    pub name: String,
    /// The base of the SSM parameters holding each release's ciphertext.
    pub parameter: String,
    /// Additional authenticated data on both the mint and every open.
    ///
    /// Derived rather than freely configured — see [`KmsKeyConfig::context`] —
    /// because a context that differed between mint and open would make
    /// `Decrypt` fail with nothing pointing at why.
    pub environment: String,
    pub fs_id: [u8; 16],
}

impl KmsKeyConfig {
    /// The encryption context for a release, identical at mint and at open by
    /// construction.
    pub fn context(&self, vid: &[u8; 32]) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("fs-id".to_string(), hex::encode(self.fs_id)),
            ("environment".to_string(), self.environment.clone()),
            ("version".to_string(), hex::encode(vid)),
        ])
    }

    /// The SSM parameter a minted ciphertext is kept in: under its release, and
    /// named after the ciphertext itself. A parameter is written once and never
    /// overwritten, so a first boot that failed after writing one must not leave
    /// the name its retry needs taken.
    pub fn parameter(&self, vid: &[u8; 32], ciphertext_sha256: &[u8; 32]) -> String {
        format!(
            "{}/{}/{}",
            self.parameter.trim_end_matches('/'),
            hex::encode(vid),
            hex::encode(&ciphertext_sha256[..8])
        )
    }
}

pub struct KmsAttestedKey {
    nsm: Arc<dyn Nsm>,
    kms: aws_sdk_kms::Client,
    ssm: aws_sdk_ssm::Client,
    sts: aws_sdk_sts::Client,
    config: KmsKeyConfig,
    /// What a receipt must chain to: the AWS Nitro root, always, outside this
    /// crate's own tests.
    receipt_root: Vec<u8>,
}

impl std::fmt::Debug for KmsAttestedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KmsAttestedKey")
            .field("name", &self.config.name)
            .field("parameter", &self.config.parameter)
            .finish_non_exhaustive()
    }
}

impl KmsAttestedKey {
    pub fn new(
        nsm: Arc<dyn Nsm>,
        kms: aws_sdk_kms::Client,
        ssm: aws_sdk_ssm::Client,
        sts: aws_sdk_sts::Client,
        config: KmsKeyConfig,
    ) -> Self {
        KmsAttestedKey {
            nsm,
            kms,
            ssm,
            sts,
            config,
            receipt_root: nitro_attestation::AWS_NITRO_ROOT_G1_PEM.as_bytes().to_vec(),
        }
    }

    /// The role this enclave's calls are signed as: what its key releases to.
    async fn role(&self) -> Result<String> {
        let me = self
            .sts
            .get_caller_identity()
            .send()
            .await
            .context("STS GetCallerIdentity")?;
        role_arn(me.arn().context("STS named no caller")?)
    }

    /// A test's own root in place of AWS's, for documents its chain signs.
    #[cfg(test)]
    fn with_receipt_root(mut self, root: &[u8]) -> Self {
        self.receipt_root = root.to_vec();
        self
    }

    /// This release's receipt for `pointer`. Called from one place: the end of
    /// [`mint`](MasterKeySource::mint), once the key was created with its final
    /// policy and the secret generated to an attested recipient.
    fn receipt(&self, pointer: &[u8]) -> Result<Vec<u8>> {
        self.nsm
            .attest(&AttestationRequest {
                user_data: Some(receipt_commitment(pointer).to_vec()),
                ..Default::default()
            })
            .context("attesting this release's key pointer")
    }

    /// Require `receipt` to be this release's own attestation of `pointer`:
    /// signed under the pinned root, with this enclave's registers, and
    /// committing to these bytes.
    ///
    /// The chain is judged at the document's own signing time, not now: a
    /// receipt is kept for as long as its release is, and a Nitro leaf is valid
    /// for hours. The time is read from the document before it is verified, and
    /// the signature then covers it. No freshness is asked of it.
    fn check_receipt(&self, pointer: &[u8], receipt: &[u8]) -> Result<()> {
        let pair = Pair::read(self.nsm.as_ref())?;
        let signed_at = nitro_attestation::parse(receipt)
            .context("the receipt is not an attestation document")?
            .timestamp();
        let verified = nitro_attestation::verify(
            receipt,
            &nitro_attestation::VerifyOptions {
                trust_root: self.receipt_root.clone(),
                now: signed_at,
                allow_untrusted_root: false,
            },
        )
        .context("the receipt does not verify")?;
        if verified.trust != nitro_attestation::Trust::ChainVerified {
            bail!("the receipt does not chain to the pinned root");
        }
        let expected = pair.registers().fold(
            nitro_attestation::Expectations::default()
                .user_data(receipt_commitment(pointer).to_vec()),
            |expected, (index, pcr)| expected.pcr(u32::from(index), pcr.to_vec()),
        );
        verified
            .expect(&expected, signed_at)
            .context("the receipt is not this release's attestation of this pointer")
    }

    /// Refuse a key this enclave could not trust with its secret: one whose
    /// policy anybody could edit, or which releases to anything but this
    /// enclave's `role` and registers ([`policy`]). Read from KMS itself, over
    /// TLS that ends in here, so the parent can withhold the answer but not
    /// forge it.
    ///
    /// Returns the key's own id, which is what the pointer records.
    async fn verify_key(&self, key_id: &str, role: &str) -> Result<String> {
        let pair = Pair::read(self.nsm.as_ref())?;
        let described = self
            .kms
            .describe_key()
            .key_id(key_id)
            .send()
            .await
            .with_context(|| format!("KMS DescribeKey {key_id}"))?;
        let metadata = described.key_metadata().context("KMS described no key")?;
        policy::check_key(metadata).with_context(|| format!("refusing KMS key {key_id}"))?;
        // Every call after DescribeKey names the key itself. KMS takes an alias
        // only there and in cryptographic operations, and a name resolved once
        // cannot be repointed between the calls that check it.
        let resolved = metadata
            .arn()
            .unwrap_or_else(|| metadata.key_id())
            .to_string();
        // A key shared through AWS RAM carries a second policy, `AWS_RAM`, which
        // KMS evaluates together with `default`. Checking `default` alone would
        // pass a key that also releases to whoever it is shared with.
        let policies = self
            .kms
            .list_key_policies()
            .key_id(&resolved)
            .send()
            .await
            .context("KMS ListKeyPolicies")?;
        let names = policies.policy_names();
        if policies.truncated() || names.len() != 1 || names[0] != "default" {
            bail!(
                "refusing KMS key {key_id}: it has the key policies {names:?}, and only one named \
                 `default` can be checked"
            );
        }
        let policy = self
            .kms
            .get_key_policy()
            .key_id(&resolved)
            .policy_name("default")
            .send()
            .await
            .context("KMS GetKeyPolicy")?;
        policy::check_policy(
            policy.policy().context("KMS returned no key policy")?,
            role,
            &pair,
        )
        .with_context(|| format!("refusing KMS key {key_id}"))?;
        // A grant outlives every later change to the policy, so one made while
        // it was still open would survive it being locked.
        let grants = self
            .kms
            .list_grants()
            .key_id(&resolved)
            .send()
            .await
            .context("KMS ListGrants")?;
        if !grants.grants().is_empty() || grants.truncated() {
            bail!(
                "refusing KMS key {key_id}: it has grants, and a grant gives its grantee what the \
                 policy does not"
            );
        }
        Ok(resolved)
    }

    /// This release's id, from the registers KMS will check.
    fn vid(&self) -> Result<[u8; 32]> {
        Ok(Pair::read(self.nsm.as_ref())?.vid())
    }

    /// This release's key, created for `role` and this enclave's registers, with
    /// its final policy in the one call: there is no moment at which anybody
    /// could edit it. Returns its ARN.
    async fn create_key(&self, role: &str) -> Result<String> {
        let pair = Pair::read(self.nsm.as_ref())?;
        let release = hex::encode(pair.vid());
        let tag = |key: &str, value: &str| {
            Tag::builder()
                .tag_key(key)
                .tag_value(value)
                .build()
                .context("building a KMS tag")
        };
        let created = self
            .kms
            .create_key()
            .policy(policy::release_policy(role, &pair))
            // The policy grants nobody `PutKeyPolicy`, which is the point, and
            // what KMS's lockout check exists to stop.
            .bypass_policy_lockout_safety_check(true)
            .key_spec(KeySpec::SymmetricDefault)
            .key_usage(KeyUsageType::EncryptDecrypt)
            .origin(OriginType::AwsKms)
            .multi_region(false)
            .description(format!("{}: release {release}", self.config.name))
            .tags(tag("enclave-name", &self.config.name)?)
            .tags(tag("enclave-release", &release)?)
            .send()
            .await
            .context("KMS CreateKey")?;
        let arn = created
            .key_metadata()
            .and_then(|m| m.arn())
            .context("KMS created a key and named no ARN")?
            .to_string();
        tracing::info!(key = %arn, "created this release's KMS key");

        // KMS is eventually consistent: a key a few seconds old can still be
        // `NotFound`, usually for seconds, occasionally for minutes.
        for attempt in 1.. {
            match self.kms.describe_key().key_id(&arn).send().await {
                Err(SdkError::ServiceError(e))
                    if e.err().is_not_found_exception() && attempt < 60 =>
                {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await
                }
                _ => break,
            }
        }
        Ok(arn)
    }

    async fn read_ciphertext(&self, pointer: &KeyPointer) -> Result<Vec<u8>> {
        let response = self
            .ssm
            .get_parameter()
            .name(&pointer.parameter)
            .send()
            .await
            .with_context(|| format!("reading SSM parameter {}", pointer.parameter))?;
        let encoded = response
            .parameter()
            .and_then(|p| p.value())
            .with_context(|| format!("SSM parameter {} has no value", pointer.parameter))?;
        let ciphertext = base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .context("SSM parameter is not base64")?;

        // Before the ciphertext is used for anything. The pointer is bound by
        // this release's receipt (`open` checked it), so this check is what
        // carries that attestation forward onto the bytes SSM actually returned.
        let actual = nitro_attestation::sha256(&ciphertext);
        if actual != pointer.ciphertext_sha256 {
            bail!(
                "SSM parameter {} does not match what this filesystem's attested pointer \
                 commits to. Expected sha256 {}, found {}.",
                pointer.parameter,
                hex::encode(pointer.ciphertext_sha256),
                hex::encode(actual)
            );
        }
        Ok(ciphertext)
    }
}

#[async_trait]
impl MasterKeySource for KmsAttestedKey {
    fn describe(&self) -> &'static str {
        "KMS, released on PCR0 and PCR16 attestation"
    }

    async fn mint(&self) -> Result<(MasterSecret, SealedKey)> {
        let vid = self.vid()?;
        let role = self.role().await?;
        let created = self.create_key(&role).await?;
        let key_id = self.verify_key(&created, &role).await?;
        let (key, recipient) = recipient(self.nsm.as_ref())?;

        let mut request = self
            .kms
            .generate_data_key()
            .key_id(&key_id)
            .number_of_bytes(MASTER_SECRET_LEN)
            .recipient(recipient);
        for (k, v) in self.config.context(&vid) {
            request = request.encryption_context(k, v);
        }
        let response = request
            .send()
            .await
            .context("KMS GenerateDataKey with a Nitro recipient")?;

        let ciphertext = response
            .ciphertext_blob()
            .context("KMS returned no CiphertextBlob")?
            .as_ref()
            .to_vec();
        // Absent, not ignored: with `Recipient` set KMS omits `Plaintext`
        // entirely, and `CiphertextForRecipient` is the only copy — encrypted
        // to a key the parent does not have.
        let for_recipient = response
            .ciphertext_for_recipient()
            .context(
                "KMS returned no CiphertextForRecipient. The request reached KMS without a \
                 recipient attestation, which would have put the key in the clear.",
            )?
            .as_ref();
        let secret = to_secret(key.unwrap_ciphertext(for_recipient)?)?;

        let ciphertext_sha256 = nitro_attestation::sha256(&ciphertext);
        let parameter = self.config.parameter(&vid, &ciphertext_sha256);
        let pointer = KeyPointer {
            parameter: parameter.clone(),
            key_id,
            context: self.config.context(&vid),
            ciphertext_sha256,
        };

        // The parameter before the pointer. `boot.rs` writes the pointer once,
        // after this, so a failure anywhere leaves a release with no pointer —
        // a first boot it can retry. The retry mints again and, its ciphertext
        // being new, writes under a new name. The reverse order would leave a
        // pointer aimed at nothing.
        self.ssm
            .put_parameter()
            .name(&parameter)
            .value(base64::engine::general_purpose::STANDARD.encode(&ciphertext))
            // `String`, not `SecureString`: the value is already KMS ciphertext
            // under a key with an attestation-bound policy. Encrypting it again
            // under a second key would add a second thing to get the policy
            // right on, and the weaker of the two would be the one that counts.
            .r#type(aws_sdk_ssm::types::ParameterType::String)
            // Named after its own ciphertext, so a parameter that already
            // exists holds exactly this; overwriting could only strand the
            // pointer it belongs to.
            .overwrite(false)
            .send()
            .await
            .with_context(|| format!("writing SSM parameter {parameter}"))?;

        // Last, and only here: the key was created with its final policy and
        // the secret generated to an attested recipient, so this pointer is one
        // this release's code made safely, and the receipt says so.
        let pointer = pointer.encode()?;
        let receipt = self.receipt(pointer.as_bytes())?;
        // Checked as every later boot will check it, before `boot.rs` locks it in
        // place: a receipt this build would refuse fails this first boot, which
        // can be retried, rather than every boot after it.
        self.check_receipt(pointer.as_bytes(), &receipt).context(
            "this release's receipt for its own key pointer does not pass, so it is not written",
        )?;
        Ok((secret, seal(pointer.as_bytes(), &receipt)?))
    }

    async fn open(&self, sealed: &SealedKey) -> Result<MasterSecret> {
        let (pointer, receipt) = unseal(sealed).context("refusing this release's key record")?;
        // Before anything the pointer says is acted on, KMS included: whatever
        // the key's policy is now, only this receipt shows the secret was made
        // safely (see the module documentation).
        self.check_receipt(&pointer, &receipt)
            .context("refusing this release's key pointer")?;
        let pointer = KeyPointer::decode(&SealedKey::from_bytes(pointer))
            .context("this release's key pointer could not be read")?;
        let expected = self.config.context(&self.vid()?);
        if pointer.context != expected {
            bail!(
                "this release's key was minted under encryption context {:?}, but this enclave \
                 is configured for {expected:?}. KMS would refuse the decrypt.",
                pointer.context
            );
        }

        // The key this release's secret was minted under, which is the one
        // Decrypt names.
        self.verify_key(&pointer.key_id, &self.role().await?)
            .await?;
        let ciphertext = self.read_ciphertext(&pointer).await?;
        let (key, recipient) = recipient(self.nsm.as_ref())?;

        let mut request = self
            .kms
            .decrypt()
            .ciphertext_blob(Blob::new(ciphertext))
            // Named explicitly rather than left to the ciphertext's own header,
            // so a pointer aimed at a different CMK fails here instead of
            // succeeding under a key nobody meant to use.
            .key_id(&pointer.key_id)
            .recipient(recipient);
        for (k, v) in pointer.context {
            request = request.encryption_context(k, v);
        }
        let response = request
            .send()
            .await
            .context("KMS Decrypt with a Nitro recipient")?;

        let for_recipient = response
            .ciphertext_for_recipient()
            .context(
                "KMS returned no CiphertextForRecipient. The request reached KMS without a \
                 recipient attestation, which would have put the key in the clear.",
            )?
            .as_ref();
        to_secret(key.unwrap_ciphertext(for_recipient)?)
    }
}

/// A fresh key pair and an attestation document naming its public key.
///
/// Both are per call, never reused and never stored. The document is what
/// KMS checks against the key policy; the key is what it encrypts to. A
/// replayed document is useless without the matching private key, which
/// exists only in this process for the length of one request.
pub(super) fn recipient(nsm: &dyn Nsm) -> Result<(RecipientKey, RecipientInfo)> {
    let key = RecipientKey::generate()?;
    let document = nsm
        .attest(&AttestationRequest {
            public_key: Some(key.public_key_der().to_vec()),
            ..Default::default()
        })
        .context("attesting the recipient public key")?;
    let info = RecipientInfo::builder()
        .key_encryption_algorithm(KeyEncryptionMechanism::RsaesOaepSha256)
        .attestation_document(Blob::new(document))
        .build();
    Ok((key, info))
}

/// The role behind a role session's ARN: STS names the caller
/// `arn:<partition>:sts::<account>:assumed-role/<role>/<session>`, and IAM the
/// role `arn:<partition>:iam::<account>:role/<role>`.
///
/// STS leaves the role's path out. A role with one would get a key whose policy
/// names it wrongly, which then refuses the enclave its own reads, so genesis
/// fails rather than releasing anywhere else; infra's role has none.
fn role_arn(caller: &str) -> Result<String> {
    if let ["arn", partition, "sts", "", account, resource] =
        caller.splitn(6, ':').collect::<Vec<_>>()[..]
    {
        if let Some(("assumed-role", session)) = resource.split_once('/') {
            if let Some((role, _)) = session.split_once('/') {
                return Ok(format!("arn:{partition}:iam::{account}:role/{role}"));
            }
        }
    }
    bail!(
        "this enclave signs as {caller}, which is not a role's session. A release's key releases \
         to the role an enclave runs as."
    )
}

fn to_secret(bytes: Zeroizing<Vec<u8>>) -> Result<MasterSecret> {
    let raw: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("KMS returned {} bytes, expected 32", bytes.len()))?;
    Ok(MasterSecret::from_bytes(raw))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_sealed_record_is_the_pointer_and_its_receipt() {
        let pointer = pointer().encode().unwrap();
        let sealed = seal(pointer.as_bytes(), b"receipt").unwrap();
        let (p, r) = unseal(&sealed).unwrap();
        assert_eq!(
            (p.as_slice(), r.as_slice()),
            (pointer.as_bytes(), &b"receipt"[..])
        );
    }

    /// What builds before receipts wrote: refused, and the error says nothing
    /// will be minted in its place.
    #[test]
    fn a_bare_pointer_is_refused() {
        let err = unseal(&pointer().encode().unwrap())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("has no receipt") && err.contains("no other is minted"),
            "{err}"
        );
        assert!(!err.contains("static development source"), "{err}");
    }

    #[test]
    fn a_sealed_record_of_another_shape_is_refused() {
        let encode = |value: ciborium::Value| {
            let mut out = Vec::new();
            ciborium::into_writer(&value, &mut out).unwrap();
            SealedKey::from_bytes(out)
        };
        use ciborium::Value::{Array, Bytes, Integer, Text};
        for (record, why) in [
            (
                Array(vec![Integer(3.into()), Bytes(vec![]), Bytes(vec![])]),
                "version 3",
            ),
            (
                Array(vec![Integer(2.into()), Bytes(vec![])]),
                "not [version",
            ),
            (
                Array(vec![Integer(2.into()), Text("p".into()), Bytes(vec![])]),
                "not [version",
            ),
            (Array(vec![]), "no version"),
        ] {
            let err = unseal(&encode(record)).unwrap_err().to_string();
            assert!(err.contains(why), "{why}: {err}");
        }
        assert!(unseal(&SealedKey::from_bytes(b"\xff\x00".to_vec())).is_err());
    }

    /// The commitment is over the exact bytes, under its own domain.
    #[test]
    fn a_receipt_commits_to_the_pointers_exact_bytes() {
        let pointer = pointer().encode().unwrap();
        let mut other = pointer.as_bytes().to_vec();
        *other.last_mut().unwrap() ^= 1;
        assert_ne!(
            receipt_commitment(pointer.as_bytes()),
            receipt_commitment(&other)
        );
        assert_ne!(
            receipt_commitment(pointer.as_bytes()),
            nitro_attestation::sha256(pointer.as_bytes()),
            "domain-separated"
        );
    }

    fn pointer() -> KeyPointer {
        KeyPointer {
            parameter: "/enclave-runtime/prod/deadbeef/master-key".to_string(),
            key_id: "arn:aws:kms:eu-west-2:123456789012:key/abc-123".to_string(),
            context: KmsKeyConfig {
                name: "k".into(),
                parameter: "p".into(),
                environment: "prod".into(),
                fs_id: [0xab; 16],
            }
            .context(&[0xcd; 32]),
            ciphertext_sha256: [0x5a; 32],
        }
    }

    #[test]
    fn a_pointer_round_trips() {
        let encoded = pointer().encode().unwrap();
        assert_eq!(KeyPointer::decode(&encoded).unwrap(), pointer());
    }

    /// The pointer goes in the roots bucket, which anyone who can read the
    /// bucket can read. If key material ever appears in it, this fails.
    #[test]
    fn a_pointer_carries_no_key_material() {
        let secret = [0x11u8; 32];
        let encoded = pointer().encode().unwrap();
        let haystack = encoded.as_bytes();
        assert!(
            !haystack
                .windows(secret.len())
                .any(|w| w == secret.as_slice()),
            "the pointer contains something 32 bytes long that should not be there"
        );
        // Only what it is supposed to carry: names, and a digest.
        assert!(haystack.len() < 512, "pointer is unexpectedly large");
    }

    /// A blob from the development source must not be misread as a pointer.
    /// Its first bytes are a marker, not CBOR, and confusing the two would mean
    /// a production build treating a plaintext key as metadata.
    #[test]
    fn a_static_key_blob_is_not_a_pointer() {
        let mut blob = b"enclave-UNSEALED-development-key-v1\n".to_vec();
        blob.extend_from_slice(&[7u8; 32]);
        let blob = SealedKey::from_bytes(blob);
        assert!(KeyPointer::decode(&blob).is_err());
        let err = format!("{:#}", unseal(&blob).unwrap_err());
        assert!(err.contains("static development source"), "{err}");
    }

    #[test]
    fn a_future_pointer_version_is_refused() {
        let mut out = Vec::new();
        ciborium::into_writer(
            &ciborium::Value::Array(vec![
                ciborium::Value::Integer((POINTER_VERSION + 1).into()),
                ciborium::Value::Text("p".into()),
                ciborium::Value::Text("k".into()),
                ciborium::Value::Map(vec![]),
                ciborium::Value::Bytes(vec![0; 32]),
            ]),
            &mut out,
        )
        .unwrap();
        let err = KeyPointer::decode(&SealedKey::from_bytes(out))
            .unwrap_err()
            .to_string();
        assert!(err.contains("version"), "unexpected error: {err}");
    }

    #[test]
    fn garbage_is_refused_rather_than_panicking() {
        for bytes in [vec![], vec![0xff; 8], b"not cbor at all".to_vec()] {
            assert!(KeyPointer::decode(&SealedKey::from_bytes(bytes)).is_err());
        }
    }

    /// The encryption context must be identical at mint and at open, and it is
    /// derived rather than configured so that it cannot drift. A change to how
    /// it is built is a change that makes every release's key unopenable, so it
    /// should have to be made deliberately.
    #[test]
    fn the_encryption_context_is_pinned_to_the_filesystem_and_release() {
        let config = KmsKeyConfig {
            name: "k".into(),
            parameter: "p".into(),
            environment: "prod".into(),
            fs_id: [0xab; 16],
        };
        assert_eq!(
            config.context(&[0xcd; 32]),
            BTreeMap::from([
                ("fs-id".to_string(), "ab".repeat(16)),
                ("environment".to_string(), "prod".to_string()),
                ("version".to_string(), "cd".repeat(32)),
            ])
        );

        // A different filesystem, environment or release is a different
        // context — so a production ciphertext cannot be opened by a staging
        // enclave, or by another release, even if it reaches the same
        // parameter.
        let other = KmsKeyConfig {
            fs_id: [0xcd; 16],
            ..config.clone()
        };
        assert_ne!(config.context(&[0xcd; 32]), other.context(&[0xcd; 32]));
        let staging = KmsKeyConfig {
            environment: "staging".into(),
            ..config.clone()
        };
        assert_ne!(config.context(&[0xcd; 32]), staging.context(&[0xcd; 32]));
        assert_ne!(config.context(&[0xcd; 32]), config.context(&[0xce; 32]));
    }

    /// Each release has its own parameter, named by its id.
    #[test]
    fn each_release_names_its_own_parameter() {
        let config = KmsKeyConfig {
            name: "aegira-prod".into(),
            parameter: "/aegira/prod/master-key".into(),
            environment: "prod".into(),
            fs_id: [0xab; 16],
        };
        assert_eq!(
            config.parameter(&[0xcd; 32], &[0xef; 32]),
            format!(
                "/aegira/prod/master-key/{}/{}",
                "cd".repeat(32),
                "ef".repeat(8)
            )
        );
        assert_ne!(
            config.parameter(&[0xcd; 32], &[0xef; 32]),
            config.parameter(&[0xcd; 32], &[0xee; 32]),
            "a retried first boot writes under a new name"
        );
    }

    #[test]
    fn a_key_releases_to_the_role_behind_the_session() {
        assert_eq!(
            role_arn("arn:aws:sts::381491919837:assumed-role/mm-vault-mutinynet-parent/i-0af8")
                .unwrap(),
            "arn:aws:iam::381491919837:role/mm-vault-mutinynet-parent"
        );
        assert_eq!(
            role_arn("arn:aws-us-gov:sts::1:assumed-role/r/s").unwrap(),
            "arn:aws-us-gov:iam::1:role/r"
        );
        for caller in [
            "arn:aws:iam::1:user/joshua",
            "arn:aws:sts::1:federated-user/joshua",
            "arn:aws:sts::1:assumed-role/no-session",
            "arn:aws:iam::1:root",
            "not an arn",
        ] {
            assert!(role_arn(caller).is_err(), "{caller}");
        }
    }

    /// The key is checked before it is used, through the real `mint`, against
    /// KMS answers replayed in order.
    mod verification {
        use super::*;
        use crate::testing::SigningNsm;
        use aws_sdk_kms::config::retry::RetryConfig;
        use aws_sdk_kms::config::SharedHttpClient;
        use aws_sdk_kms::config::{BehaviorVersion, Credentials, Region};
        use aws_smithy_http_client::test_util::infallible_client_fn;
        use aws_smithy_http_client::test_util::{ReplayEvent, StaticReplayClient};
        use aws_smithy_types::body::SdkBody;
        use nitro_attestation::testing::TestChain;
        use nitro_nsm::PCR_GUEST;
        use serde_json::json;
        use std::sync::Mutex;
        use std::time::{Duration, SystemTime, UNIX_EPOCH};

        const ROLE: &str = "arn:aws:iam::1:role/parent";
        const KEY: &str = "arn:aws:kms:us-east-1:1:key/k";

        fn answer(status: u16, body: serde_json::Value) -> ReplayEvent {
            ReplayEvent::new(
                http::Request::builder()
                    .method("POST")
                    .uri("https://kms.us-east-1.amazonaws.com/")
                    .body(SdkBody::empty())
                    .unwrap(),
                http::Response::builder()
                    .status(status)
                    .header("content-type", "application/x-amz-json-1.1")
                    .body(SdkBody::from(body.to_string()))
                    .unwrap(),
            )
        }

        /// STS's answer for the instance role's session.
        const IDENTITY: &str =
            "<GetCallerIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
             <GetCallerIdentityResult>\
             <Arn>arn:aws:sts::1:assumed-role/parent/i-0</Arn>\
             <UserId>AROA:i-0</UserId><Account>1</Account>\
             </GetCallerIdentityResult>\
             <ResponseMetadata><RequestId>r</RequestId></ResponseMetadata>\
             </GetCallerIdentityResponse>";

        fn identity() -> ReplayEvent {
            ReplayEvent::new(
                http::Request::builder()
                    .method("POST")
                    .uri("https://sts.us-east-1.amazonaws.com/")
                    .body(SdkBody::empty())
                    .unwrap(),
                http::Response::builder()
                    .status(200)
                    .header("content-type", "text/xml")
                    .body(SdkBody::from(IDENTITY))
                    .unwrap(),
            )
        }

        fn metadata() -> serde_json::Value {
            json!({
                "KeyId": "k", "Arn": KEY, "Origin": "AWS_KMS", "KeyManager": "CUSTOMER",
                "MultiRegion": false, "KeySpec": "SYMMETRIC_DEFAULT",
                "KeyUsage": "ENCRYPT_DECRYPT", "KeyState": "Enabled"
            })
        }

        fn described() -> ReplayEvent {
            answer(200, json!({ "KeyMetadata": metadata() }))
        }

        /// `CreateKey`'s answer, then the `DescribeKey` that waits for it.
        fn created() -> Vec<ReplayEvent> {
            vec![
                answer(200, json!({ "KeyMetadata": metadata() })),
                described(),
            ]
        }

        fn policy_names(names: &[&str]) -> ReplayEvent {
            answer(200, json!({ "PolicyNames": names, "Truncated": false }))
        }

        fn policy(policy: serde_json::Value) -> ReplayEvent {
            answer(
                200,
                json!({ "Policy": policy.to_string(), "PolicyName": "default" }),
            )
        }

        /// What this enclave creates its key with.
        fn locked(pair: &Pair) -> serde_json::Value {
            serde_json::from_str(&policy::release_policy(ROLE, pair)).unwrap()
        }

        /// An enclave with its guest measured and locked, as the runtime leaves
        /// it before it asks for a key, signing under its own test root.
        fn measured() -> SigningNsm {
            let nsm = SigningNsm::new().unwrap();
            nsm.extend_pcr(PCR_GUEST, b"guest").unwrap();
            nsm.lock_pcr(PCR_GUEST).unwrap();
            nsm
        }

        /// The key source, with each service answered by its own client. Its
        /// receipts must chain to `nsm`'s root.
        fn enclave(
            nsm: SigningNsm,
            kms: SharedHttpClient,
            ssm: SharedHttpClient,
            sts: SharedHttpClient,
        ) -> (KmsAttestedKey, Pair) {
            let root = nsm.trust_root();
            let pair = Pair::read(&nsm).unwrap();
            let kms = aws_sdk_kms::Client::from_conf(
                aws_sdk_kms::Config::builder()
                    .behavior_version(BehaviorVersion::latest())
                    .region(Region::new("us-east-1"))
                    .credentials_provider(Credentials::for_tests())
                    .retry_config(RetryConfig::disabled())
                    .http_client(kms)
                    .build(),
            );
            let ssm = aws_sdk_ssm::Client::from_conf(
                aws_sdk_ssm::Config::builder()
                    .behavior_version(aws_sdk_ssm::config::BehaviorVersion::latest())
                    .region(aws_sdk_ssm::config::Region::new("us-east-1"))
                    .credentials_provider(Credentials::for_tests())
                    .retry_config(aws_sdk_ssm::config::retry::RetryConfig::disabled())
                    .http_client(ssm)
                    .build(),
            );
            let sts = aws_sdk_sts::Client::from_conf(
                aws_sdk_sts::Config::builder()
                    .behavior_version(aws_sdk_sts::config::BehaviorVersion::latest())
                    .region(aws_sdk_sts::config::Region::new("us-east-1"))
                    .credentials_provider(Credentials::for_tests())
                    .http_client(sts)
                    .build(),
            );
            let config = KmsKeyConfig {
                name: "mm-vault-test".into(),
                parameter: "/p".into(),
                environment: "test".into(),
                fs_id: [7; 16],
            };
            let source =
                KmsAttestedKey::new(Arc::new(nsm), kms, ssm, sts, config).with_receipt_root(&root);
            (source, pair)
        }

        /// An enclave with a measured guest, whose KMS answers `events` in order.
        fn source(events: Vec<ReplayEvent>) -> (KmsAttestedKey, StaticReplayClient, Pair) {
            let replay = StaticReplayClient::new(events);
            let (source, pair) = enclave(
                measured(),
                SharedHttpClient::new(replay.clone()),
                // Never reached: every test stops at or before KMS.
                SharedHttpClient::new(StaticReplayClient::new(vec![])),
                // Asked once, by `mint` or `open`.
                SharedHttpClient::new(StaticReplayClient::new(vec![identity()])),
            );
            (source, replay, pair)
        }

        fn pair_vid(source: &KmsAttestedKey) -> [u8; 32] {
            source.vid().unwrap()
        }

        async fn mint_error(source: &KmsAttestedKey) -> String {
            match source.mint().await {
                Ok(_) => panic!("mint should fail"),
                Err(err) => format!("{err:#}"),
            }
        }

        #[tokio::test]
        async fn an_editable_key_is_refused_before_it_mints() {
            let editable = json!({ "Version": "2012-10-17", "Statement": [
                { "Effect": "Allow", "Principal": { "AWS": "arn:aws:iam::1:root" },
                  "Action": "kms:*", "Resource": "*" }
            ]});
            let mut events = created();
            events.extend([described(), policy_names(&["default"]), policy(editable)]);
            let (source, replay, _) = source(events);
            let err = mint_error(&source).await;
            assert!(
                err.contains(&format!("refusing KMS key {KEY}")) && err.contains("allows kms:*"),
                "{err}"
            );
            assert_eq!(
                replay.actual_requests().count(),
                5,
                "GenerateDataKey was never sent"
            );
        }

        #[tokio::test]
        async fn a_key_with_grants_is_refused() {
            let (_, _, pair) = source(vec![]);
            let grant = json!({ "Grants": [{ "GrantId": "g", "KeyId": "k" }], "Truncated": false });
            let mut events = created();
            events.extend([
                described(),
                policy_names(&["default"]),
                policy(locked(&pair)),
                answer(200, grant),
            ]);
            let (source, _, _) = source(events);
            let err = mint_error(&source).await;
            assert!(err.contains("it has grants"), "{err}");
        }

        /// A record this release's own genesis could have written: its receipt is
        /// genuine, so what is under test is the key behind it.
        fn sealed(source: &KmsAttestedKey) -> SealedKey {
            let pointer = KeyPointer {
                parameter: "/p".into(),
                key_id: KEY.into(),
                context: source.config.context(&pair_vid(source)),
                ciphertext_sha256: [0; 32],
            }
            .encode()
            .unwrap();
            let receipt = source.receipt(pointer.as_bytes()).unwrap();
            seal(pointer.as_bytes(), &receipt).unwrap()
        }

        async fn open_error(source: &KmsAttestedKey) -> String {
            match source.open(&sealed(source)).await {
                Ok(_) => panic!("refused"),
                Err(err) => format!("{err:#}"),
            }
        }

        /// Every boot after genesis checks the key its filesystem names before
        /// it reads the sealed copy.
        #[tokio::test]
        async fn an_editable_key_is_refused_before_it_opens() {
            let editable = json!({ "Version": "2012-10-17", "Statement": [
                { "Effect": "Allow", "Principal": { "AWS": "*" },
                  "Action": "kms:PutKeyPolicy", "Resource": "*" }
            ]});
            let (source, replay, _) = source(vec![
                described(),
                policy_names(&["default"]),
                policy(editable),
            ]);
            let err = open_error(&source).await;
            assert!(err.contains("allows kms:PutKeyPolicy"), "{err}");
            assert_eq!(replay.actual_requests().count(), 3);
        }

        /// The same image in another deployment has the same registers, and a key
        /// made for its role is not this one's.
        #[tokio::test]
        async fn a_key_for_another_role_is_refused() {
            let (_, _, pair) = source(vec![]);
            let theirs: serde_json::Value =
                serde_json::from_str(&policy::release_policy("arn:aws:iam::2:role/parent", &pair))
                    .unwrap();
            let (source, _, _) = source(vec![
                described(),
                policy_names(&["default"]),
                policy(theirs),
            ]);
            let err = open_error(&source).await;
            assert!(
                err.contains("aws:PrincipalArn") && err.contains(ROLE),
                "{err}"
            );
        }

        /// Genesis creates the key with its final policy, checks what KMS holds,
        /// and then asks it for the secret.
        #[tokio::test]
        async fn genesis_creates_a_locked_key_and_uses_it() {
            let (_, _, pair) = source(vec![]);
            let stop = json!({ "__type": "DisabledException", "message": "the test stops here" });
            let mut events = created();
            events.extend([
                described(),
                policy_names(&["default"]),
                policy(locked(&pair)),
                answer(200, json!({ "Grants": [], "Truncated": false })),
                answer(400, stop),
            ]);
            let (source, replay, _) = source(events);
            let err = mint_error(&source).await;
            assert!(err.contains("GenerateDataKey"), "{err}");

            let requests: Vec<_> = replay.actual_requests().collect();
            assert_eq!(requests.len(), 7);
            let create: serde_json::Value =
                serde_json::from_slice(requests[0].body().bytes().unwrap()).unwrap();
            assert_eq!(
                requests[0].headers().get("x-amz-target"),
                Some("TrentService.CreateKey")
            );
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(create["Policy"].as_str().unwrap())
                    .unwrap(),
                locked(&pair)
            );
            assert_eq!(create["BypassPolicyLockoutSafetyCheck"], true);
            assert_eq!(create["MultiRegion"], false);
            let release = hex::encode(pair.vid());
            assert_eq!(
                create["Description"],
                format!("mm-vault-test: release {release}")
            );
            assert_eq!(
                create["Tags"],
                json!([
                    { "TagKey": "enclave-name", "TagValue": "mm-vault-test" },
                    { "TagKey": "enclave-release", "TagValue": release }
                ])
            );
            // Every call after names the key it created.
            let generate: serde_json::Value =
                serde_json::from_slice(requests[6].body().bytes().unwrap()).unwrap();
            assert_eq!(generate["KeyId"], KEY);
        }

        /// A key shared through AWS RAM has a second policy that KMS honours
        /// beside `default`; it is refused before either is read.
        #[tokio::test]
        async fn a_key_shared_through_ram_is_refused() {
            let mut events = created();
            events.extend([described(), policy_names(&["default", "AWS_RAM"])]);
            let (source, replay, _) = source(events);
            let err = mint_error(&source).await;
            assert!(err.contains("AWS_RAM"), "{err}");
            assert_eq!(
                replay.actual_requests().count(),
                4,
                "nothing read past the list"
            );
        }
        /// A test's own receipt: whatever registers, commitment and signing time
        /// a case needs, signed by `chain`.
        fn forge(chain: &TestChain, pair: &Pair, pointer: &[u8], at: SystemTime) -> Vec<u8> {
            chain
                .document_from(nitro_attestation::AttestationDocument {
                    module_id: "i-0test-enc0000000000".into(),
                    timestamp_ms: at.duration_since(UNIX_EPOCH).unwrap().as_millis() as u64,
                    digest: "SHA384".into(),
                    pcrs: pair
                        .registers()
                        .map(|(index, pcr)| (u32::from(index), pcr.to_vec()))
                        .collect(),
                    certificate: chain.leaf.clone(),
                    cabundle: chain.cabundle.clone(),
                    public_key: None,
                    user_data: Some(receipt_commitment(pointer).to_vec()),
                    nonce: None,
                })
                .unwrap()
        }

        fn refusal(result: Result<()>) -> String {
            format!("{:#}", result.expect_err("refused"))
        }

        /// Only this release's own attestation of these exact bytes, under the
        /// pinned root, passes.
        #[test]
        fn a_receipt_must_be_this_releases_attestation_of_this_pointer() {
            let chain = TestChain::new().unwrap();
            let (source, _, pair) = source(vec![]);
            let source = source.with_receipt_root(chain.root_der());
            let now = SystemTime::now();
            let ours = forge(&chain, &pair, b"pointer", now);
            source.check_receipt(b"pointer", &ours).unwrap();

            let other_image = Pair {
                pcr0: [1; 48],
                ..pair.clone()
            };
            let other_guest = Pair {
                guests: vec![[1; 48]],
                ..pair.clone()
            };
            let one_more_guest = Pair {
                guests: vec![pair.guests[0], [1; 48]],
                ..pair.clone()
            };
            let mut tampered = ours.clone();
            *tampered.last_mut().unwrap() ^= 1;
            // What QEMU's NSM makes: the right contents, no signature.
            let unsigned = {
                let ciborium::Value::Array(mut sign1) = ciborium::from_reader(&ours[..]).unwrap()
                else {
                    panic!("COSE_Sign1 is an array")
                };
                sign1[3] = ciborium::Value::Bytes(vec![]);
                let mut out = Vec::new();
                ciborium::into_writer(&ciborium::Value::Array(sign1), &mut out).unwrap();
                out
            };
            for (receipt, why) in [
                (
                    forge(&chain, &other_image, b"pointer", now),
                    "PCR0 mismatch",
                ),
                (
                    forge(&chain, &other_guest, b"pointer", now),
                    "PCR16 mismatch",
                ),
                (
                    forge(&chain, &one_more_guest, b"pointer", now),
                    "PCR17 holds",
                ),
                (
                    forge(&chain, &pair, b"another pointer", now),
                    "user_data mismatch",
                ),
                (
                    forge(&TestChain::new().unwrap(), &pair, b"pointer", now),
                    "does not chain to the expected root",
                ),
                (tampered, "signature is not valid"),
                (unsigned, "signature is not valid"),
                (vec![], "not an attestation document"),
            ] {
                let err = refusal(source.check_receipt(b"pointer", &receipt));
                assert!(err.contains(why), "{why}: {err}");
            }
        }

        /// A release can stay down for longer than any Nitro certificate lives.
        /// Its receipt is judged at the time it was signed, so it still opens,
        /// with the root, the signature and every certificate still checked.
        #[test]
        fn a_receipt_outlives_its_certificates() {
            let now = SystemTime::now();
            let day = Duration::from_secs(24 * 3600);
            let chain = TestChain::with_validity(now - 400 * day, now - 399 * day).unwrap();
            let (source, _, pair) = source(vec![]);
            let source = source.with_receipt_root(chain.root_der());
            let receipt = forge(&chain, &pair, b"pointer", now - 399 * day - day / 2);
            source.check_receipt(b"pointer", &receipt).unwrap();
            // Judged now, as a live attestation is, the same document fails.
            let live = nitro_attestation::verify(
                &receipt,
                &nitro_attestation::VerifyOptions {
                    trust_root: chain.root_der().to_vec(),
                    now,
                    allow_untrusted_root: false,
                },
            );
            assert!(format!("{:#}", live.unwrap_err()).contains("not valid at the given time"));
            // A document stamped where its chain was not valid is not one.
            for at in [now, now - 401 * day] {
                let err = refusal(
                    source.check_receipt(b"pointer", &forge(&chain, &pair, b"pointer", at)),
                );
                assert!(err.contains("not valid at the given time"), "{err}");
            }
        }

        /// KMS, SSM and STS, kept in memory, for whole mints and opens. Every key
        /// is `KEY` with this release's locked policy, and each ciphertext opens
        /// to the secret it was made for, encrypted to the public key the
        /// request's attestation names, as KMS does.
        struct Account {
            policy: String,
            secrets: Mutex<BTreeMap<Vec<u8>, [u8; 32]>>,
            parameters: Mutex<BTreeMap<String, String>>,
            /// Every KMS and SSM call, by target.
            calls: Mutex<Vec<String>>,
        }

        impl Account {
            fn new() -> (Arc<Account>, KmsAttestedKey, Pair) {
                let nsm = measured();
                let pair = Pair::read(&nsm).unwrap();
                let account = Arc::new(Account {
                    policy: policy::release_policy(ROLE, &pair),
                    secrets: Mutex::default(),
                    parameters: Mutex::default(),
                    calls: Mutex::default(),
                });
                let serving = account.clone();
                let http = infallible_client_fn(move |request| serving.answer(request));
                let (source, _) = enclave(nsm, http.clone(), http.clone(), http);
                (account, source, pair)
            }

            /// A new secret and its ciphertext, as `GenerateDataKey` makes them.
            fn secret(&self) -> (Vec<u8>, [u8; 32]) {
                let mut secrets = self.secrets.lock().unwrap();
                let n = secrets.len() as u8;
                let pair = (format!("ciphertext-{n}").into_bytes(), [n + 1; 32]);
                secrets.insert(pair.0.clone(), pair.1);
                pair
            }

            fn calls(&self) -> Vec<String> {
                self.calls.lock().unwrap().clone()
            }

            fn answer(&self, request: http::Request<SdkBody>) -> http::Response<SdkBody> {
                let b64 = base64::engine::general_purpose::STANDARD;
                let Some(target) = request.headers().get("x-amz-target") else {
                    // STS has no target: it is the query protocol.
                    return http::Response::builder()
                        .status(200)
                        .header("content-type", "text/xml")
                        .body(SdkBody::from(IDENTITY))
                        .unwrap();
                };
                let target = target.to_str().unwrap().to_string();
                self.calls.lock().unwrap().push(target.clone());
                let body: serde_json::Value =
                    serde_json::from_slice(request.body().bytes().unwrap()).unwrap();
                let to_recipient = |secret: &[u8; 32]| {
                    let document = b64
                        .decode(body["Recipient"]["AttestationDocument"].as_str().unwrap())
                        .unwrap();
                    let public = nitro_attestation::parse(&document)
                        .unwrap()
                        .public_key
                        .unwrap();
                    b64.encode(crate::keys::recipient::tests::for_recipient(
                        &public, secret,
                    ))
                };
                let answer = match target.as_str() {
                    "TrentService.CreateKey" | "TrentService.DescribeKey" => {
                        json!({ "KeyMetadata": metadata() })
                    }
                    "TrentService.ListKeyPolicies" => {
                        json!({ "PolicyNames": ["default"], "Truncated": false })
                    }
                    "TrentService.GetKeyPolicy" => {
                        json!({ "Policy": self.policy, "PolicyName": "default" })
                    }
                    "TrentService.ListGrants" => json!({ "Grants": [], "Truncated": false }),
                    "TrentService.GenerateDataKey" => {
                        let (ciphertext, secret) = self.secret();
                        json!({ "KeyId": KEY, "CiphertextBlob": b64.encode(ciphertext),
                                "CiphertextForRecipient": to_recipient(&secret) })
                    }
                    "TrentService.Decrypt" => {
                        let ciphertext = b64
                            .decode(body["CiphertextBlob"].as_str().unwrap())
                            .unwrap();
                        let secret = self.secrets.lock().unwrap()[&ciphertext];
                        json!({ "KeyId": KEY, "CiphertextForRecipient": to_recipient(&secret) })
                    }
                    "AmazonSSM.PutParameter" => {
                        let (name, value) = (
                            body["Name"].as_str().unwrap(),
                            body["Value"].as_str().unwrap(),
                        );
                        self.parameters
                            .lock()
                            .unwrap()
                            .insert(name.into(), value.into());
                        json!({ "Version": 1 })
                    }
                    "AmazonSSM.GetParameter" => {
                        let name = body["Name"].as_str().unwrap();
                        let value = self.parameters.lock().unwrap()[name].clone();
                        json!({ "Parameter": { "Name": name, "Value": value, "Type": "String" } })
                    }
                    other => panic!("no answer for {other}"),
                };
                http::Response::builder()
                    .status(200)
                    .header("content-type", "application/x-amz-json-1.1")
                    .body(SdkBody::from(answer.to_string()))
                    .unwrap()
            }
        }

        /// A receipt this build would refuse fails the first boot, which can be
        /// retried, instead of being handed back to be locked in place.
        #[tokio::test]
        async fn a_first_boot_checks_its_own_receipt() {
            let (_, source, _) = Account::new();
            let source = source.with_receipt_root(TestChain::new().unwrap().root_der());
            let err = match source.mint().await {
                Ok(_) => panic!("minted"),
                Err(err) => format!("{err:#}"),
            };
            assert!(
                err.contains("is not written")
                    && err.contains("does not chain to the expected root"),
                "{err}"
            );
        }

        /// A first boot mints and seals; a restart opens the same secret. The
        /// restart is the same source: `open` keeps nothing from `mint`, and its
        /// root is what stays the same across real restarts (AWS's).
        #[tokio::test]
        async fn genesis_then_a_restart_opens_the_same_secret() {
            let (account, source, _) = Account::new();
            let (minted, sealed) = source.mint().await.unwrap();
            let opened = source.open(&sealed).await.unwrap();
            assert_eq!(opened.expose_secret(), minted.expose_secret());
            assert!(account
                .calls()
                .contains(&"TrentService.Decrypt".to_string()));
        }

        /// Someone who can write the roots bucket and act as the role, outside
        /// the enclave, makes a key with exactly this release's locked policy
        /// and a secret they generated in the clear, and plants a pointer to it.
        /// Every check of the key's current state passes; the pointer is still
        /// refused, before KMS or SSM is asked anything.
        #[tokio::test]
        async fn a_planted_pointer_is_refused_though_its_key_passes_every_check() {
            let (account, source, _) = Account::new();
            // This release's genuine first boot, whose record the attacker can read.
            let (_, genuine) = source.mint().await.unwrap();
            let (_, genuine_receipt) = unseal(&genuine).unwrap();

            let (ciphertext, _theirs) = account.secret();
            let parameter = "/p/theirs".to_string();
            account.parameters.lock().unwrap().insert(
                parameter.clone(),
                base64::engine::general_purpose::STANDARD.encode(&ciphertext),
            );
            let planted = KeyPointer {
                parameter,
                key_id: KEY.into(),
                context: source.config.context(&source.vid().unwrap()),
                ciphertext_sha256: nitro_attestation::sha256(&ciphertext),
            }
            .encode()
            .unwrap();
            source.verify_key(KEY, ROLE).await.unwrap();

            let calls = account.calls().len();
            let theirs = TestChain::new().unwrap();
            let pair = Pair::read(source.nsm.as_ref()).unwrap();
            for (record, why) in [
                // As every record was before receipts.
                (planted.clone(), "has no receipt"),
                // Signed by a chain of their own.
                (
                    seal(
                        planted.as_bytes(),
                        &forge(&theirs, &pair, planted.as_bytes(), SystemTime::now()),
                    )
                    .unwrap(),
                    "does not chain to the expected root",
                ),
                // This release's genuine receipt, under their pointer.
                (
                    seal(planted.as_bytes(), &genuine_receipt).unwrap(),
                    "user_data mismatch",
                ),
            ] {
                let err = match source.open(&record).await {
                    Ok(_) => panic!("{why}: opened"),
                    Err(err) => format!("{err:#}"),
                };
                assert!(err.contains(why), "{why}: {err}");
            }
            assert_eq!(
                account.calls().len(),
                calls,
                "nothing was asked of KMS or SSM"
            );
        }

        /// The receipt binds the pointer, and the pointer the ciphertext's hash:
        /// another ciphertext under the same parameter is refused before Decrypt.
        #[tokio::test]
        async fn a_substituted_ciphertext_is_refused() {
            let (account, source, _) = Account::new();
            let (_, sealed) = source.mint().await.unwrap();
            let (other, _) = account.secret();
            for value in account.parameters.lock().unwrap().values_mut() {
                *value = base64::engine::general_purpose::STANDARD.encode(&other);
            }
            let err = match source.open(&sealed).await {
                Ok(_) => panic!("opened"),
                Err(err) => format!("{err:#}"),
            };
            assert!(err.contains("does not match"), "{err}");
            assert_eq!(
                account
                    .calls()
                    .iter()
                    .filter(|c| *c == "TrentService.Decrypt")
                    .count(),
                0
            );
        }
    }
}
