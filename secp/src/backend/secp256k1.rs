use once_cell::sync::Lazy;
use subtle::{ConditionallySelectable, ConstantTimeGreater};

#[cfg(all(feature = "k256", not(feature = "secp256k1")))]
use k256::elliptic_curve::point::AffineCoordinates as _;

#[cfg(all(feature = "k256", not(feature = "secp256k1")))]
use k256::elliptic_curve::point::DecompactPoint as _;

#[cfg(feature = "k256")]
use k256::elliptic_curve::sec1::ToEncodedPoint as _;

use crate::errors::InvalidPointBytes;
use crate::scalars::ct_slice_lex_cmp;
use crate::{MaybePoint, MaybeScalar, Point, Scalar};

pub(crate) fn scalar_from_be(bytes: &[u8]) -> Option<Scalar> {
    Scalar::try_from(bytes).ok()
}

pub const SCALAR_BYTES: usize = 32;

/// This is a big-endian representation of the secp256k1 curve order `n`.
pub(crate) const CURVE_ORDER_BYTES: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

/// This is a big-endian representation of the secp256k1 curve order `n` minus one.
pub(crate) const CURVE_ORDER_MINUS_ONE_BYTES: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x40,
];

/// The largest possible 256-bit integer, represented as a byte array.
pub(crate) const MAX_U256: [u8; 32] = [0xFF; 32];

/// Half the curve order, rounded up. Used for low-s normalisation of signatures.
pub(crate) static SCALAR_HALF_ORDER: Lazy<Scalar> = Lazy::new(|| {
    let bytes: &[u8] = &[
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b,
        0x20, 0xa0u8,
    ];
    scalar_from_be(bytes).unwrap()
});

pub(crate) static SCALAR_MAX: Lazy<Scalar> = Lazy::new(|| {
    let bytes: &[u8] = &CURVE_ORDER_MINUS_ONE_BYTES;
    scalar_from_be(bytes).unwrap()
});

// Perform elementwise XOR on two arrays and return the resulting output array.
pub(crate) fn xor_arrays<T, const SIZE: usize>(arr1: &[T; SIZE], arr2: &[T; SIZE]) -> [T; SIZE]
where
    T: Copy + Default + std::ops::BitXor<Output = T>,
{
    let mut xored = [T::default(); SIZE];
    for i in 0..SIZE {
        xored[i] = arr1[i] ^ arr2[i];
    }
    xored
}

impl Scalar {
    /// Serializes the scalar to a big-endian byte array representation.
    ///
    /// # Warning
    ///
    /// Use cautiously. Non-constant time operations on these bytes
    /// could reveal secret key material.
    pub fn serialize(&self) -> [u8; 32] {
        #[cfg(feature = "secp256k1")]
        return self.inner.secret_bytes();

        #[cfg(feature = "k256")]
        return self.inner.to_bytes().into();
    }

    /// Converts a 32-byte array into a `Scalar` by interpreting it as a big-endian
    /// integer `z` and returning `(z % (n-1)) + 1`, where `n` is the secp256k1
    /// curve order. This always returns a valid non-zero scalar in the range `[1, n)`.
    /// All operations are constant-time, except if `z` works out to be zero.
    ///
    /// The probability that `z_bytes` represents an integer `z` larger than the
    /// curve order is only about 1 in 2^128, but nonetheless this function makes a
    /// best-effort attempt to parse all inputs in constant time and reduce them to
    /// an integer in the range `[1, n)`.
    pub fn reduce_from(z_bytes: &[u8; 32]) -> Self {
        let reduced = MaybeScalar::reduce_from_internal(z_bytes, &CURVE_ORDER_MINUS_ONE_BYTES);
        // this will never be zero, because `z` is in the range `[0, n-1)`
        (reduced + Scalar::one()).unwrap()
    }
}

impl MaybeScalar {
    /// Serializes the scalar to a big-endian byte array representation.
    ///
    /// # Warning
    ///
    /// Use cautiously. Non-constant time operations on these bytes
    /// could reveal secret key material.
    pub fn serialize(&self) -> [u8; 32] {
        match self {
            Self::Valid(scalar) => scalar.serialize(),
            Self::Zero => [0; 32],
        }
    }

    /// Converts a 32-byte array into a `MaybeScalar` by interpreting it as
    /// a big-endian integer `z` and reducing `z` modulo some given `modulus`
    /// in constant time. This modulus must less than or equal to the secp256k1
    /// curve order `n`.
    ///
    /// Unfortunately libsecp256k1 does not expose this functionality, so we have done
    /// our best to reimplement modular reduction in constant time using only scalar
    /// arithmetic on numbers in the  range `[0, n)`.
    ///
    /// Instead of taking the remainder `z % modulus` directly (which we can't do with
    /// libsecp256k1), we use XOR to compute the relative distances from `z` and `modulus`
    /// to some independent constant, specifically `MAX_U256`. We denote the distances as:
    ///
    /// - `q = MAX_U256 - z` and
    /// - `r = MAX_U256 - modulus`
    ///
    /// As long as both distances are guaranteed to be smaller than the curve order `n`, this
    /// gives us a way to compute `z % modulus` safely in constant time: by computing the
    /// difference of the two relative distances:
    ///
    /// ```notrust
    /// r - q = (MAX_U256 - modulus) - (MAX_U256 - z)
    ///       = z - modulus
    /// ```
    ///
    /// The above is only needed when `z` might be greater than the `modulus`. If instead
    /// `z < modulus`, we set `q = z` and return `q` in constant time, throwing away the
    /// result of subtracting `r - q`.
    fn reduce_from_internal(z_bytes: &[u8; 32], modulus: &[u8; 32]) -> MaybeScalar {
        // Modulus must be less than or equal to `n`, as `n-1` is the largest number we can represent.
        debug_assert!(modulus <= &CURVE_ORDER_BYTES);
        let modulus_neg_bytes = xor_arrays(&modulus, &MAX_U256);

        // Modulus must not be too small either, or we won't be able
        // to represent the distance to MAX_U256.
        debug_assert!(modulus_neg_bytes <= CURVE_ORDER_BYTES);

        // Although we cannot operate arithmetically on numbers larger than `n-1`, we can
        // still use XOR to subtract from a number represented by all one-bits, such as
        // MAX_U256.
        let z_bytes_neg = xor_arrays(z_bytes, &MAX_U256);


        let z_needs_reduction = ct_slice_lex_cmp(z_bytes, modulus).ct_gt(&std::cmp::Ordering::Less);

        let q_bytes = <[u8; 32]>::conditional_select(
            z_bytes,      // `z < modulus`; set `q = z`
            &z_bytes_neg, // `z >= modulus`; set `q = MAX_U256 - z` (implies q <= modulus)
            z_needs_reduction,
        );

        // By this point, we know for sure that `q_bytes` represents an integer less than `n`,
        // so `try_from` should always work here.
        let q = MaybeScalar::try_from(&q_bytes).unwrap();

        // Modulus distance `r` should also always be less than the curve order.
        let r = MaybeScalar::try_from(&modulus_neg_bytes).unwrap();

        // if z < modulus
        //   return q = z
        //
        // else
        //  return r - q = (MAX_U256 - modulus) - (MAX_U256 - z)
        //               = MAX_U256 - modulus - MAX_U256 + z
        //               = z - modulus
        MaybeScalar::conditional_select(&q, &(r - q), z_needs_reduction)
    }

    /// Converts a 32-byte array into a `MaybeScalar` by interpreting it as
    /// a big-endian integer `z` and reducing `z` modulo the secp256k1 curve
    /// order `n` in constant time.
    ///
    /// The probability that `z_bytes` represents an integer `z` larger than the
    /// curve order is only about 1 in 2^128, but nonetheless this function makes a
    /// best-effort attempt to parse all inputs in constant time and reduce them to
    /// an integer in the range `[0, n)`.
    pub fn reduce_from(z_bytes: &[u8; 32]) -> Self {
        Self::reduce_from_internal(z_bytes, &CURVE_ORDER_BYTES)
    }
}

/// Converts any unsigned integer number into a MaybeScalar.
impl From<u128> for MaybeScalar {
    fn from(value: u128) -> Self {
        if value == 0 {
            return MaybeScalar::Zero;
        }

        let mut arr = [0; 32];
        arr[16..].clone_from_slice(&value.to_be_bytes());

        #[cfg(feature = "secp256k1")]
        let inner = secp256k1::SecretKey::from_slice(&arr).unwrap();

        #[cfg(feature = "k256")]
        let inner = k256::NonZeroScalar::from_repr(arr.into()).unwrap();

        MaybeScalar::from(inner)
    }
}

impl From<Scalar> for [u8; 32] {
    /// Serializes the scalar to a big-endian byte array representation.
    fn from(scalar: Scalar) -> Self {
        scalar.serialize()
    }
}

impl From<MaybeScalar> for [u8; 32] {
    /// Serializes the scalar to a big-endian byte array representation.
    fn from(maybe_scalar: MaybeScalar) -> Self {
        maybe_scalar.serialize()
    }
}

/// secp256k1 generator, uncompressed SEC1 encoding.
pub(crate) const GENERATOR_POINT_BYTES: [u8; 65] = [
    0x04, // The DER encoding tag
    //
    // The X coordinate of the generator.
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
    //
    // The Y coordinate of the generator.
    0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08, 0xa8,
    0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4, 0xb8,
];

impl Point {
    /// Serializes the point into compressed DER encoding. This consists of a parity
    /// byte at the beginning, which is either `0x02` (even parity) or `0x03` (odd parity),
    /// followed by the big-endian encoding of the point's X-coordinate.
    pub fn serialize(&self) -> [u8; 33] {
        #[cfg(feature = "secp256k1")]
        return self.inner.serialize();

        #[cfg(feature = "k256")]
        return {
            let encoded_point = self.inner.to_encoded_point(true);
            <[u8; 33]>::try_from(encoded_point.as_bytes()).unwrap()
        };
    }

    /// Serializes the point into BIP340 X-only representation. This consists solely of the
    /// big-endian encoding of the point's X-coordinate.
    pub fn serialize_xonly(&self) -> [u8; 32] {
        #[cfg(feature = "secp256k1")]
        return self.inner.x_only_public_key().0.serialize();

        #[cfg(feature = "k256")]
        return <[u8; 32]>::from(self.inner.as_affine().x());
    }

    /// Parses a point with even parity from a BIP340 X-only public-key serialization representation.
    ///
    /// Every possible non-zero X-coordinate on the secp256k1 curve has exactly
    /// two corresponding Y-coordinates: one even, and one odd. This function computes
    /// the point for which the X-coordinate is represented by `x_bytes`, and the Y-coordinate
    /// is even.
    pub fn lift_x(x_bytes: &[u8; 32]) -> Result<Point, InvalidPointBytes> {
        #[cfg(feature = "secp256k1")]
        return secp256k1::XOnlyPublicKey::from_slice(x_bytes)
            .map(|xonly| Point::from((xonly, secp256k1::Parity::Even)))
            .map_err(|_| InvalidPointBytes);

        #[cfg(feature = "k256")]
        return {
            let point_opt = k256::AffinePoint::decompact(x_bytes.into())
                .and_then(k256::elliptic_curve::point::NonIdentity::new);

            Option::<k256::elliptic_curve::point::NonIdentity<_>>::from(point_opt)
                .map(k256::PublicKey::from)
                .map(Point::from)
                .ok_or(InvalidPointBytes)
        };
    }
}

impl MaybePoint {
    /// Serializes the point into compressed DER encoding. This consists of a parity
    /// byte at the beginning, which is either `0x02` (even parity) or `0x03` (odd parity),
    /// followed by the big-endian encoding of the point's X-coordinate.
    ///
    /// If `self == MaybePoint::Infinity`, this returns 33 zero bytes.
    pub fn serialize(&self) -> [u8; 33] {
        match self {
            Self::Valid(point) => point.serialize(),
            Self::Infinity => [0; 33],
        }
    }

    /// Serializes the point into BIP340 X-only representation. This consists solely of the
    /// big-endian encoding of the point's X-coordinate.
    ///
    /// If `self == MaybePoint::Infinity`, this returns 32 zero bytes.
    pub fn serialize_xonly(&self) -> [u8; 32] {
        match self {
            Self::Valid(point) => point.serialize_xonly(),
            Self::Infinity => [0; 32],
        }
    }
}

impl From<Point> for [u8; 33] {
    /// Serializes the point to DER-compressed format.
    fn from(point: Point) -> Self {
        point.serialize()
    }
}

impl From<MaybePoint> for [u8; 33] {
    /// Serializes the point to DER-compressed format.
    ///
    /// Returns 33 zero bytes if `maybe_point == MaybePoint::Infinity`.
    fn from(maybe_point: MaybePoint) -> Self {
        maybe_point.serialize()
    }
}
