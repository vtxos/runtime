//! An added share, as the app stores it.
//!
//! [`crate::net::Enclave::add_share`] gives a key another 2-of-2: a second share for the phone's
//! side, random, and the enclave's share that goes with it. These 96 bytes are all it takes to use
//! it, on any phone, with nothing else kept:
//!
//! ```text
//!   X, x-only (32) ‖ id_c, the enclave's identifier (32) ‖ x_n, the share (32)
//! ```
//!
//! **They hold the share itself**, where a [`super::keys::WalletRecord`] is useless without its
//! passkey: the app encrypts them before it puts them anywhere. They carry no checksum either. A
//! changed byte gives a share the enclave refuses at the first sign-in, so the app's encryption
//! is what detects a damaged copy.

pub use enclave_auth::client::Client;
use threshold::identifier::Identifier;
use threshold::keys::VerifyingKey;
use threshold::scalar::{scalar_from_bytes, scalar_to_bytes};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

/// The length of an added share, stored.
pub const LEN: usize = 96;

/// An added share's client, to store. Only for a client [`crate::net::Enclave::add_share`] made:
/// any other's identifier is not its share's, and [`decode`] would make another client of it.
pub fn encode(client: &Client) -> Zeroizing<[u8; LEN]> {
    let mut bytes = Zeroizing::new([0; LEN]);
    // Without its prefix, which is always 02: every wallet key is even-Y.
    bytes[..32].copy_from_slice(&client.group_key()[1..]);
    bytes[32..64].copy_from_slice(&client.runtime().serialize());
    let mut share = scalar_to_bytes(&client.key_package().secret_share);
    bytes[64..].copy_from_slice(&share);
    share.zeroize();
    bytes
}

/// The client [`encode`] stored. The copy handed in is scrubbed.
pub fn decode(bytes: Vec<u8>) -> Result<Client> {
    let bytes = Zeroizing::new(bytes);
    let malformed = |what: &str| Error::Protocol(format!("the stored share: {what}"));
    let bytes: &[u8; LEN] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| malformed(&format!("{} bytes, not {LEN}", bytes.len())))?;
    let part = |i: usize| -> Zeroizing<[u8; 32]> {
        Zeroizing::new(bytes[i * 32..(i + 1) * 32].try_into().expect("32 bytes"))
    };
    let mut group = [2; 33];
    group[1..].copy_from_slice(&part(0)[..]);
    let group = VerifyingKey::deserialize(&group).map_err(|e| malformed(&e.to_string()))?;
    let runtime = Identifier::deserialize(&part(1)).map_err(|e| malformed(&e.to_string()))?;
    let share = scalar_from_bytes(&part(2)).map_err(|e| malformed(&e.to_string()))?;
    Client::from_share(group, runtime, share).map_err(|e| malformed(&e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::Scalar;
    use threshold::point;

    /// `f(z) = 7 + 3z`, so `X = 7·G`, with the enclave at 2.
    fn stored() -> [u8; LEN] {
        let x = point::serialize_compressed(&point::base_mul(&Scalar::from(7u64)));
        assert_eq!(x[0], 2);
        let mut bytes = [0; LEN];
        bytes[..32].copy_from_slice(&x[1..]);
        bytes[63] = 2;
        bytes[95] = 9;
        bytes
    }

    #[test]
    fn a_share_reads_back_as_it_was_stored() {
        let client = decode(stored().to_vec()).unwrap();
        assert_eq!(*encode(&client), stored());
        assert_eq!(client.key_package().secret_share, Scalar::from(9u64));
    }

    #[test]
    fn what_is_not_a_share_is_refused() {
        assert!(decode(stored()[..95].to_vec()).is_err());
        assert!(decode(vec![0; LEN]).is_err());
        let mut zero = stored();
        zero[95] = 0;
        assert!(decode(zero.to_vec()).is_err(), "a zero share");
        let mut past = stored();
        past[64..].fill(0xff);
        assert!(decode(past.to_vec()).is_err(), "past the group order");
    }
}
