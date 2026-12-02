use crate::error::Error;
use k256::elliptic_curve::PrimeField;
use k256::{FieldBytes, Scalar};

/// Decode a 32-byte big-endian scalar, rejecting zero.
pub fn scalar_from_bytes(b: &[u8; 32]) -> Result<Scalar, Error> {
    let s = scalar_from_bytes_allow_zero(b)?;
    if s.is_zero().into() {
        return Err(Error::InvalidZeroScalar);
    }
    Ok(s)
}

/// Decode a 32-byte big-endian scalar: canonical only, so an encoding at or
/// past the group order is refused rather than reduced (BIP-340 requires it of
/// signatures, and one value then has one encoding everywhere). Zero is allowed.
pub fn scalar_from_bytes_allow_zero(b: &[u8; 32]) -> Result<Scalar, Error> {
    Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(*b))).ok_or(Error::InvalidScalar)
}

/// Encode a scalar to 32-byte big-endian.
pub fn scalar_to_bytes(s: &Scalar) -> [u8; 32] {
    let bytes = s.to_bytes();
    // k256::Scalar::to_bytes() returns big-endian GenericArray<u8, U32>
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Negate a scalar: n - s mod n.
pub fn scalar_negate(s: &Scalar) -> Scalar {
    -s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The group order of secp256k1, big-endian.
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];

    /// `n`, `n + 1` and all ones are not scalars; `n − 1` is; zero is allowed
    /// here and refused where a share is expected.
    #[test]
    fn a_non_canonical_encoding_is_refused() {
        let refused =
            |b: &[u8; 32]| matches!(scalar_from_bytes_allow_zero(b), Err(Error::InvalidScalar));
        assert!(refused(&N));
        let mut n_plus_one = N;
        n_plus_one[31] += 1;
        assert!(refused(&n_plus_one));
        assert!(refused(&[0xff; 32]));
        let mut n_minus_one = N;
        n_minus_one[31] -= 1;
        let s = scalar_from_bytes_allow_zero(&n_minus_one).unwrap();
        assert_eq!(scalar_to_bytes(&s), n_minus_one);
        assert!(scalar_from_bytes_allow_zero(&[0; 32]).is_ok());
        assert!(matches!(
            scalar_from_bytes(&[0; 32]),
            Err(Error::InvalidZeroScalar)
        ));
    }
}
