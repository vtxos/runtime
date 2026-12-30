//! What `/auth/*` carries, as JSON. The runtime reads the requests and writes the answers; a
//! client does the reverse, so both share these.
//!
//! Requests reject unknown fields: an extra field is a 400 rather than ignored. Binary values are
//! hex, except the two single-use ids, which are unpadded base64url. DKG packages are JSON strings
//! in `threshold`'s format.

use serde::{Deserialize, Serialize};
use threshold::ecdh::{Partial, PartialBytes};

/// `register/options`: the wallet's round one, its commitment and proof of knowledge, nothing
/// secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterOptionsRequest {
    pub dkg: WalletCommitment,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletCommitment {
    /// threshold's JSON.
    pub round1_package: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterOptionsResponse {
    /// Base64url, 56 bytes: an opaque ticket for this registration, good for five minutes and
    /// spent by the `register/verify` that verifies. Sent back as received, and signed whole.
    pub registration_id: String,
    pub dkg: RuntimeDeal,
}

/// The runtime's round one, and the share it deals the wallet, as threshold's JSON.
#[derive(Clone, Serialize, Deserialize)]
pub struct RuntimeDeal {
    pub round1_package: String,
    /// `f_c(id_w)`.
    pub round2_package: String,
}

// Redacting Debug: `round2_package` is a dealt share.
impl std::fmt::Debug for RuntimeDeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeDeal")
            .field("round1_package", &self.round1_package)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterVerifyRequest {
    pub registration_id: String,
    pub dkg: WalletDeal,
    /// Hex, 64 bytes: BIP-340 by the wallet's finished share over
    /// [`crate::approval::register`].
    pub signature: String,
    pub ecdh: WirePartial,
}

/// The wallet's round one again, as sent to `register/options` (the ticket binds it, and the
/// runtime derives its polynomial from it a second time), and the share the wallet deals the
/// runtime, `f_w(id_c)`, as threshold's JSON.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletDeal {
    pub round1_package: String,
    pub round2_package: String,
}

// Redacting Debug: `round2_package` is a dealt share.
impl std::fmt::Debug for WalletDeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletDeal").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterVerifyResponse {
    pub tenant_id: String,
    /// `X`, compressed, hex.
    pub group_key: String,
    /// The runtime's ECDH partial: with it the wallet derives the same `k`.
    pub ecdh: WirePartial,
}

/// What a sign-in will approve: one interaction, for the tenant whose group key this is.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestOptionsRequest {
    /// `X`, compressed and even-Y, hex: names the tenant.
    pub group_key: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub query: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestOptionsResponse {
    /// Base64url, 56 bytes: an opaque ticket for this interaction, good for a minute and spent
    /// by the `request/verify` that verifies. Sent back as received, and signed whole.
    pub challenge_id: String,
}

/// One sign-in, answering one challenge. The interaction and the group key are sent again: the
/// runtime kept nothing when it issued the ticket, and the ticket binds them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestVerifyRequest {
    pub challenge_id: String,
    /// `X`, compressed and even-Y, hex: as sent to `request/options`.
    pub group_key: String,
    /// `id_w`, hex, 32 bytes: which share of the wallet key signs this. A key may have several.
    pub wallet: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub query: Option<String>,
    /// Hex, 64 bytes: BIP-340 by the wallet's share over [`crate::approval::request`].
    pub signature: String,
    /// The wallet's ECDH partial, over the same message.
    pub ecdh: WirePartial,
}

/// The token, and how long it has to be spent.
#[derive(Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    pub token: String,
    /// Seconds. This bounds the time to *start* an interaction, and is not how
    /// long one may run once started.
    pub expires_in_secs: u64,
    /// The runtime's ECDH partial: with it the wallet derives the same `k`.
    pub ecdh: WirePartial,
}

// Redacting Debug: `token` admits an interaction.
impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenResponse")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish_non_exhaustive()
    }
}

/// Where another share is added. Its challenge is `request/options`' for a `POST` here.
pub const ADD_SHARE_PATH: &str = "/auth/shares/add";

/// `shares/add`: another share of the wallet key, approved by one there is.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddShareRequest {
    pub challenge_id: String,
    /// `X`, compressed and even-Y, hex: as sent to `request/options`.
    pub group_key: String,
    /// `id_w`, hex, 32 bytes: the share that approves.
    pub wallet: String,
    /// `Y_n`, compressed, hex: the new share's public point.
    pub share: String,
    /// `d`, hex, 32 bytes ([`crate::client::second_share`]). Secret: with the approving share it
    /// gives the new one.
    pub offset: String,
    /// Hex, 64 bytes: BIP-340 by the approving share over [`crate::approval::add_share`].
    pub signature: String,
}

// Redacting Debug: `offset` is secret.
impl std::fmt::Debug for AddShareRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AddShareRequest")
            .field("share", &self.share)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddShareResponse {
    /// `Y_c'`, compressed, hex: the runtime's verifying share in the new pair.
    pub runtime_share: String,
}

/// An ECDH partial on the wire ([`threshold::ecdh`]): compressed points and a scalar, hex.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WirePartial {
    pub share: String,
    pub a: String,
    pub b: String,
    pub s: String,
}

impl WirePartial {
    pub fn encode(partial: &Partial) -> Self {
        let bytes = partial.to_bytes();
        WirePartial {
            share: hex::encode(bytes.share),
            a: hex::encode(bytes.a),
            b: hex::encode(bytes.b),
            s: hex::encode(bytes.s),
        }
    }

    /// `None` for anything that is not three points and a scalar of the right sizes.
    pub fn decode(&self) -> Option<Partial> {
        Partial::from_bytes(&PartialBytes {
            share: hex_array(&self.share)?,
            a: hex_array(&self.a)?,
            b: hex_array(&self.b)?,
            s: hex_array(&self.s)?,
        })
        .ok()
    }
}

pub(crate) fn hex_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    hex::decode(text.trim()).ok()?.try_into().ok()
}
