//! Another 2-of-2 of a key that has one: a second share for one holder, and the other holder's
//! share that goes with it, under the same group key.
//!
//! ```text
//!   x = λ_w·x_w + λ_c·x_c          the pair there is, at id_w and id_c
//!   d = λ_w·x_w − λ_n·x_n          w sends, with Y_n = x_n·G and id_n = H(Y_n)
//!   x_c' = (d + λ_c·x_c) / λ_c'    c's new share, at the same id_c
//!   x = λ_n·x_n + λ_c'·x_c'        the pair it makes
//! ```
//!
//! `w` is the holder that wants another share ([`offer`]), a wallet, and `c` the other one
//! ([`accept`]), the runtime. `w` picks `x_n` at random and `c` never learns it: `d` is one
//! equation in two unknowns, `x_w` and `x_n`. The pair there was still works, and the shares of
//! one do not combine with the shares of the other.
//!
//! **`d` is secret.** With the old share of `w` it gives the new one, so it is never logged.
//!
//! **Why not the DKG again.** Run with each holder's first secret and fresh coefficients, it
//! keeps the key too (`tests/frost_test.rs`, the restore test). But a holder needs that first
//! secret, and keeps its identifier. This needs a share and nothing else, so an added share can
//! add another, and each has an identifier of its own.

use alloc::collections::BTreeMap;

use k256::{ProjectivePoint, Scalar};
use rand_core::{CryptoRng, RngCore};

use crate::error::Error;
use crate::identifier::Identifier;
use crate::keys::{KeyPackage, PublicKeyPackage, VerifyingKey};
use crate::lagrange::lagrange_coeff_at_zero;
use crate::point;
use crate::random::mod_n_random;

/// `w`'s half: another share of the key `key` is a share of, random, and `d`. The other holder,
/// `peer`, works out its own new share from `d` and the new share's public point.
pub fn offer(
    key: &KeyPackage,
    peer: &Identifier,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(KeyPackage, Scalar), Error> {
    let new = package(key.verifying_key.clone(), mod_n_random(rng))?;
    let offset = part(key, peer) - part(&new, peer);
    Ok((new, offset))
}

/// `c`'s half: its share of the new pair, and the pair's public package. `key` and `peer` are the
/// pair there is, `share` is `Y_n` and `offset` is `d`.
///
/// Refused unless the two shares add up to the group key, so a pair that would not sign is never
/// made. That check is also what ties `offset` to `share`.
pub fn accept(
    key: &KeyPackage,
    peer: &Identifier,
    share: &ProjectivePoint,
    offset: &Scalar,
) -> Result<(KeyPackage, PublicKeyPackage), Error> {
    let new = Identifier::derive(&point::serialize_compressed(share))?;
    if new == key.identifier || new == *peer {
        return Err(Error::DuplicateIdentifier);
    }
    let set = [key.identifier.clone(), new.clone()];
    let ours = lagrange_coeff_at_zero(&key.identifier, &set);
    let inverse = Option::<Scalar>::from(ours.invert()).ok_or(Error::InvalidZeroScalar)?;
    let secret_share = (*offset + part(key, peer)) * inverse;
    if bool::from(secret_share.is_zero()) {
        return Err(Error::InvalidZeroScalar);
    }
    let verifying_share = point::base_mul(&secret_share);

    let sum = *share * lagrange_coeff_at_zero(&new, &set) + verifying_share * ours;
    if !point::points_equal(&sum, &key.verifying_key.point) {
        return Err(Error::InvalidSecretShare);
    }
    Ok((
        KeyPackage {
            identifier: key.identifier.clone(),
            secret_share,
            verifying_share,
            verifying_key: key.verifying_key.clone(),
            min_signers: 2,
        },
        PublicKeyPackage {
            verifying_shares: BTreeMap::from([
                (key.identifier.clone(), verifying_share),
                (new, *share),
            ]),
            verifying_key: key.verifying_key.clone(),
        },
    ))
}

/// An added share's key package, from the share alone, and the verifying share `peer` has in
/// its pair: `Y_c' = (X − λ_n·Y_n) / λ_c'`.
///
/// Any scalar gives a pair. Whether `peer` holds the other half, only using it tells.
pub fn from_share(
    group: VerifyingKey,
    peer: &Identifier,
    share: Scalar,
) -> Result<(KeyPackage, ProjectivePoint), Error> {
    let key = package(group, share)?;
    if key.identifier == *peer {
        return Err(Error::DuplicateIdentifier);
    }
    let set = [key.identifier.clone(), peer.clone()];
    let ours = key.verifying_share * lagrange_coeff_at_zero(&key.identifier, &set);
    let inverse = Option::<Scalar>::from(lagrange_coeff_at_zero(peer, &set).invert())
        .ok_or(Error::InvalidZeroScalar)?;
    let peer_share = (key.verifying_key.point - ours) * inverse;
    if point::is_identity(&peer_share) {
        return Err(Error::InvalidPoint);
    }
    Ok((key, peer_share))
}

/// A share's key package, at the identifier an added share has: `SHA-256(Y_n) mod n`.
fn package(group: VerifyingKey, share: Scalar) -> Result<KeyPackage, Error> {
    if bool::from(share.is_zero()) {
        return Err(Error::InvalidZeroScalar);
    }
    let verifying_share = point::base_mul(&share);
    Ok(KeyPackage {
        identifier: Identifier::derive(&point::serialize_compressed(&verifying_share))?,
        secret_share: share,
        verifying_share,
        verifying_key: group,
        min_signers: 2,
    })
}

/// `λ·x`: what `key`'s share adds to the group secret in a pair with `peer`.
fn part(key: &KeyPackage, peer: &Identifier) -> Scalar {
    let set = [key.identifier.clone(), peer.clone()];
    lagrange_coeff_at_zero(&key.identifier, &set) * key.secret_share
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    /// The group secret `x`, and a pair of it: `f(1)` and `f(2)` for a random `f` with
    /// `f(0) = x`.
    fn pair() -> (Scalar, KeyPackage, KeyPackage) {
        let (x, slope) = (mod_n_random(&mut OsRng), mod_n_random(&mut OsRng));
        let at = |n: u16| {
            let identifier = Identifier::from_u16(n).unwrap();
            let secret_share = x + slope * identifier.to_scalar();
            KeyPackage {
                identifier,
                secret_share,
                verifying_share: point::base_mul(&secret_share),
                verifying_key: VerifyingKey::new(point::base_mul(&x)),
                min_signers: 2,
            }
        };
        (x, at(1), at(2))
    }

    /// Another pair, made from the pair `(w, c)`.
    fn another(w: &KeyPackage, c: &KeyPackage) -> (KeyPackage, KeyPackage) {
        let (new, d) = offer(w, &c.identifier, &mut OsRng).unwrap();
        let (ours, public) = accept(c, &w.identifier, &new.verifying_share, &d).unwrap();
        assert_eq!(ours.identifier, c.identifier);
        assert_eq!(
            public.verifying_shares,
            BTreeMap::from([
                (ours.identifier.clone(), ours.verifying_share),
                (new.identifier.clone(), new.verifying_share),
            ])
        );
        (new, ours)
    }

    /// What two shares add up to: the group secret, when they are a pair.
    fn sum(a: &KeyPackage, b: &KeyPackage) -> Scalar {
        part(a, &b.identifier) + part(b, &a.identifier)
    }

    /// Both pairs add up to one secret, and so does a third made from the second.
    #[test]
    fn every_pair_is_a_pair_of_the_same_key() {
        let (x, w, c) = pair();
        let (w2, c2) = another(&w, &c);
        let (w3, c3) = another(&w2, &c2);
        for (w, c) in [(&w, &c), (&w2, &c2), (&w3, &c3)] {
            assert_eq!(sum(w, c), x);
        }
        assert_ne!(c.secret_share, c2.secret_share);
        assert_ne!(c2.secret_share, c3.secret_share);
    }

    /// One pair's share is no use with the other pair's, even when it claims the other's
    /// identifier.
    #[test]
    fn shares_of_two_pairs_do_not_combine() {
        let (x, w, c) = pair();
        let (w2, c2) = another(&w, &c);
        assert_ne!(sum(&w, &c2), x);
        assert_ne!(sum(&w2, &c), x);

        let mut posing = w.clone();
        posing.identifier = w2.identifier.clone();
        assert_ne!(sum(&posing, &c2), x);
    }

    #[test]
    fn a_pair_that_does_not_add_up_is_refused() {
        let (_, w, c) = pair();
        let (new, d) = offer(&w, &c.identifier, &mut OsRng).unwrap();
        let (other, _) = offer(&w, &c.identifier, &mut OsRng).unwrap();
        let refused = |share: &KeyPackage, d: Scalar| {
            accept(&c, &w.identifier, &share.verifying_share, &d).is_err()
        };
        assert!(!refused(&new, d));
        assert!(refused(&new, d + Scalar::ONE));
        assert!(refused(&other, d));
        assert!(refused(&new, Scalar::ZERO));
    }

    /// The share alone gives back what both holders had when it was added.
    #[test]
    fn an_added_share_is_enough_to_use_it() {
        let (_, w, c) = pair();
        let (w2, c2) = another(&w, &c);
        let (key, peer_share) =
            from_share(w.verifying_key.clone(), &c.identifier, w2.secret_share).unwrap();
        assert_eq!(key.identifier, w2.identifier);
        assert_eq!(key.verifying_share, w2.verifying_share);
        assert_eq!(peer_share, c2.verifying_share);
        assert!(from_share(w.verifying_key, &c.identifier, Scalar::ZERO).is_err());
    }
}
