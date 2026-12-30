//! Another 2-of-2 of a wallet key that exists: a second wallet share, and the runtime's share that
//! goes with it, under the same group key.
//!
//! ```text
//!   x = λ_w·x_w + λ_c·x_c          the pair there is, at id_w and id_c
//!   d = λ_w·x_w − λ_n·x_n          the wallet sends, with Y_n = x_n·G and id_n = H(Y_n)
//!   x_c' = (d + λ_c·x_c) / λ_c'    the runtime's new share, at the same id_c
//!   x = λ_n·x_n + λ_c'·x_c'        the pair it makes
//! ```
//!
//! The wallet picks `x_n` at random and the runtime never learns it: `d` is one equation in two
//! unknowns, `x_w` and `x_n`. The pair there was still works, and the shares of one do not combine
//! with the shares of the other.
//!
//! **`d` is secret.** With the old wallet share it gives the new one, so it is never logged.
//!
//! `X` stays, and with it everything that hangs off it: the tenant, its pool and `k`.

use k256::{ProjectivePoint, Scalar};
use threshold::identifier::Identifier;
use threshold::lagrange::lagrange_coeff_at_zero;
use threshold::point;

use super::key::WalletKey;

/// The runtime's half of a new pair, from the pair `key`: `share` is `Y_n`, the new wallet
/// share's public point, and `offset` is `d`.
///
/// Refused unless the two shares add up to the group key, so a pair that would not sign is never
/// kept. That check is also what ties `offset` to `Y_n`.
pub fn add(key: &WalletKey, share: &ProjectivePoint, offset: &Scalar) -> Result<WalletKey, String> {
    let signer = key.signer();
    let wallet =
        Identifier::derive(&point::serialize_compressed(share)).map_err(|e| e.to_string())?;
    if &wallet == signer || &wallet == key.wallet() {
        return Err("the new share's identifier is already a holder's".into());
    }
    let now = [signer.clone(), key.wallet().clone()];
    let next = [signer.clone(), wallet.clone()];

    let ours = *offset + lagrange_coeff_at_zero(signer, &now) * key.secret_share();
    let inverse = Option::<Scalar>::from(lagrange_coeff_at_zero(signer, &next).invert())
        .ok_or("the runtime's coefficient is zero")?;
    let secret = ours * inverse;
    if bool::from(secret.is_zero()) {
        return Err("the runtime's new share is zero".into());
    }
    let verifying = point::base_mul(&secret);

    let group = &key.public_key_package().verifying_key;
    let sum = *share * lagrange_coeff_at_zero(&wallet, &next)
        + verifying * lagrange_coeff_at_zero(signer, &next);
    if !point::points_equal(&sum, &group.point) {
        return Err("the new shares are not shares of this wallet key".into());
    }
    Ok(WalletKey::from_parts(
        group.clone(),
        (signer.clone(), verifying),
        (wallet, *share),
        secret,
        None,
    ))
}

#[cfg(test)]
mod tests {
    use super::super::signing::Signing;
    use super::super::testing::{answer, enrol, second_share};
    use super::*;
    use k256::schnorr::signature::hazmat::PrehashVerifier;
    use threshold::ecdh::Session;
    use threshold::keys::KeyPackage;

    const MESSAGE: [u8; 32] = [5; 32];

    fn signature(key: &WalletKey, wallet: &KeyPackage) -> Result<[u8; 64], String> {
        let messages = vec![MESSAGE.to_vec()];
        let (signing, commitments) = Signing::begin(key, &messages);
        let rounds = answer(wallet, key.signer(), &messages, &commitments);
        signing.finish(&rounds).map(|s| s[0])
    }

    fn signs(key: &WalletKey, wallet: &KeyPackage) -> bool {
        let Ok(bytes) = signature(key, wallet) else {
            return false;
        };
        let x_only = point::serialize_x_only(&key.public_key_package().verifying_key.point);
        k256::schnorr::VerifyingKey::from_bytes(&x_only)
            .unwrap()
            .verify_prehash(
                &MESSAGE,
                &k256::schnorr::Signature::try_from(&bytes[..]).unwrap(),
            )
            .is_ok()
    }

    /// `k`, by the runtime's own [`super::super::tenant_key`].
    fn pool_key(key: &WalletKey, wallet: &KeyPackage) -> [u8; 32] {
        let (_, partial) = Session::start(
            &wallet.verifying_key.point,
            &wallet.identifier,
            &wallet.secret_share,
            b"t",
            &mut crate::random::Rng,
        )
        .unwrap();
        let (k, _) = super::super::tenant_key(key, &partial, b"t").unwrap();
        *k.expose_secret()
    }

    /// Both pairs sign for one key and open one pool, and so does a third made from the second.
    #[test]
    fn every_pair_is_a_pair_of_the_same_key() {
        let (_, registered, first) = enrol(&[7; 32], &[9; 16]);
        let one = registered.key;
        let (second, d) = second_share(&first, one.signer());
        let two = add(&one, &second.verifying_share, &d).unwrap();
        let (third, d) = second_share(&second, two.signer());
        let three = add(&two, &third.verifying_share, &d).unwrap();

        for (key, wallet) in [(&one, &first), (&two, &second), (&three, &third)] {
            assert_eq!(key.group_key(), one.group_key());
            assert_eq!(key.signer(), one.signer());
            assert_eq!(key.wallet(), &wallet.identifier);
            assert!(signs(key, wallet));
            assert_eq!(pool_key(key, wallet), pool_key(&one, &first));
        }
        assert_ne!(one.secret_share(), two.secret_share());
    }

    /// One pair's wallet share is no use with the other pair's runtime share, even when it
    /// claims the other's identifier.
    #[test]
    fn shares_of_two_pairs_do_not_combine() {
        let (_, registered, first) = enrol(&[7; 32], &[9; 16]);
        let one = registered.key;
        let (second, d) = second_share(&first, one.signer());
        let two = add(&one, &second.verifying_share, &d).unwrap();
        assert!(!signs(&two, &first));
        assert!(!signs(&one, &second));

        let mut posing = first.clone();
        posing.identifier = second.identifier.clone();
        posing.verifying_share = second.verifying_share;
        assert!(!signs(&two, &posing));
    }

    #[test]
    fn a_pair_that_does_not_add_up_is_refused() {
        let (_, registered, first) = enrol(&[7; 32], &[9; 16]);
        let key = registered.key;
        let (second, d) = second_share(&first, key.signer());
        let (other, _) = second_share(&first, key.signer());
        assert!(add(&key, &second.verifying_share, &(d + Scalar::ONE)).is_err());
        assert!(add(&key, &other.verifying_share, &d).is_err());
        assert!(add(&key, &second.verifying_share, &Scalar::ZERO).is_err());
    }
}
