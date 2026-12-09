use once_cell::sync::Lazy;

#[cfg(not(feature = "secp256k1"))]
use p384::elliptic_curve::point::AffineCoordinates as _;
use p384::elliptic_curve::sec1::ToEncodedPoint as _;

use crate::errors::InvalidPointBytes;
use crate::{MaybePoint, MaybeScalar, Point, Scalar};

/// Build a scalar from a big-endian byte array of the active backend's width.
///
/// Fork addition. The original calls `Scalar::try_from(&[u8; 32])` directly,
/// which cannot express a 48- or 66-byte scalar.
pub(crate) fn scalar_from_be(bytes: &[u8]) -> Option<Scalar> {
    use p384::elliptic_curve::ops::Reduce;
    if bytes.len() != SCALAR_BYTES {
        return None;
    }
    // Reduce the full byte string modulo the group order. For a value already
    // below the order this is the identity.
    use p384::elliptic_curve::bigint::{ArrayEncoding as _, U384};
    use p384::Scalar as P384Scalar;
    if bytes.len() != 48 {
        return None;
    }
    use p384::elliptic_curve::generic_array::GenericArray;
    // from_slice returns Option<&GenericArray>, not a Result.
    type Fbs = <p384::NistP384 as p384::elliptic_curve::Curve>::FieldBytesSize;
    // Length is checked above, so from_slice cannot panic here.
    let arr: GenericArray<u8, Fbs> = *GenericArray::<u8, Fbs>::from_slice(bytes);
    let fe = P384Scalar::reduce(U384::from_be_byte_array(arr));
    // CtOption, not Option: convert explicitly.
    let nz = p384::NonZeroScalar::new(fe.into()).into_option()?;
    Some(Scalar::from(nz))
}

/// Byte width of a serialized scalar for the active backend.
///
/// Fork addition. The original hardcodes 32 throughout, which is correct for
/// secp256k1 and wrong for any wider curve. P-384 needs 48; P-521 needs 66.
pub const SCALAR_BYTES: usize = 48;

/// P-384 curve order `n`, big-endian.
///
/// Fork addition. Taken from FIPS 186-4 / SEC2. The order has no short
/// closed form; `2^384 - 2^128 - 2^96 + 2^32 - 1` is the field prime `p`.
pub(crate) const CURVE_ORDER_BYTES: [u8; 48] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF, 0x58, 0x1A, 0x0D, 0xB2,
    0x48, 0xB0, 0xA7, 0x7A, 0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73,
];

/// Half the curve order, rounded up. Used for low-s normalisation of signatures.
pub(crate) static SCALAR_HALF_ORDER: Lazy<Scalar> = Lazy::new(|| {
    let bytes: &[u8] = &[
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xe3, 0xb1, 0xa6, 0xc0,
        0xfa, 0x1b, 0x96, 0xef, 0xac, 0x0d, 0x06, 0x60, 0x84, 0x58, 0x04, 0xbd,
        0x76, 0x76, 0x0c, 0xb5, 0x66, 0x62, 0x86, 0x89,
    ];
    scalar_from_be(bytes).unwrap()
});

pub(crate) static SCALAR_MAX: Lazy<Scalar> = Lazy::new(|| {
    // n - 1. Subtract one from the last byte; P-384's n ends 0x73,
    // so no borrow is needed.
    let mut b: [u8; 48] = CURVE_ORDER_BYTES;
    let last = b.len() - 1;
    b[last] -= 1;
    scalar_from_be(&b).unwrap()
});

impl Scalar {
    /// P-384 serialization. Fork addition; the width differs per backend, so
    /// this is a separate method rather than a generic return type.
    pub fn serialize(&self) -> [u8; 48] {
        let bytes = self.inner.to_bytes();
        let mut out = [0u8; 48];
        out.copy_from_slice(bytes.as_slice());
        out
    }

    /// P-384 entry point. Fork addition.
    ///
    /// Separate from `reduce_from` rather than generic over the width, because
    /// the secp256k1 reduction is a hand-rolled constant-time circuit
    /// built around a 32-byte all-ones array and cannot be widened without
    /// rewriting it. A generic signature would also require
    /// `TryFrom<&[u8; N]>` for every `N`, which is not provable.
    pub fn reduce_from(z_bytes: &[u8; 48]) -> Self {
        use p384::elliptic_curve::bigint::{ArrayEncoding as _, NonZero, U384};
        let modulus = NonZero::new(U384::from_be_slice(&CURVE_ORDER_BYTES).wrapping_sub(&U384::ONE)).unwrap();
        let reduced = U384::from_be_slice(z_bytes).rem(&modulus).wrapping_add(&U384::ONE);
        scalar_from_be(&reduced.to_be_byte_array()).unwrap()
    }
}

impl MaybeScalar {
    /// P-384 variant. Fork addition; see `Scalar::serialize`.
    pub fn serialize(&self) -> [u8; 48] {
        match self {
            Self::Valid(scalar) => scalar.serialize(),
            Self::Zero => [0; 48],
        }
    }

    /// P-384 entry point. Fork addition; see the note on `Scalar::reduce_from`.
    pub fn reduce_from(z_bytes: &[u8; 48]) -> Self {
        Self::reduce_from_p384(z_bytes)
    }

    /// P-384 reduction. Fork addition.
    ///
    /// The secp256k1 path is a hand-rolled constant-time reduction
    /// against a 32-byte modulus, built around `MAX_U256` and `xor_arrays`.
    /// Replicating that for a 48-byte modulus means rewriting the whole
    /// arithmetic, which is not what this fork is for.
    ///
    /// So the P-384 path defers to `elliptic-curve`'s `Reduce`, which is
    /// constant-time by construction for these curves. That is a deliberate
    /// trade: correctness of the reduction over a byte-identical port of the
    /// original's reduction circuit.
    fn reduce_from_p384<const N: usize>(z_bytes: &[u8; N]) -> Self {
        // Reduce modulo the group order, not the field prime.
        use p384::elliptic_curve::bigint::{ArrayEncoding as _, U384};
        use p384::elliptic_curve::generic_array::GenericArray;
        use p384::elliptic_curve::ops::Reduce;
        use p384::Scalar as P384Scalar;
        type Fbs = <p384::NistP384 as p384::elliptic_curve::Curve>::FieldBytesSize;
        let arr: GenericArray<u8, Fbs> =
            *GenericArray::<u8, Fbs>::from_slice(&z_bytes[..]);
        let fe = <P384Scalar as Reduce<U384>>::reduce(U384::from_be_byte_array(arr));
        match p384::NonZeroScalar::new(fe.into()).into_option() {
            Some(nz) => Self::from(Scalar::from(nz)),
            None => Self::Zero,
        }
    }
}

/// Converts any unsigned integer number into a MaybeScalar.
impl From<u128> for MaybeScalar {
    fn from(value: u128) -> Self {
        if value == 0 {
            return MaybeScalar::Zero;
        }

        let mut arr = [0u8; 48];
        arr[32..].clone_from_slice(&value.to_be_bytes());

        // Reduce the wide array modulo the order, then build the
        // scalar. A u128 is far below the P-384 order, so the
        // reduction is the identity; this exists to keep the
        // helper total rather than to exercise reduction.
        use p384::elliptic_curve::generic_array::GenericArray;
        use p384::elliptic_curve::ops::Reduce;
        use p384::elliptic_curve::bigint::{ArrayEncoding as _, U384};
        use p384::Scalar as P384Scalar;
        type Fbs = <p384::NistP384 as p384::elliptic_curve::Curve>::FieldBytesSize;
        let ga: GenericArray<u8, Fbs> =
            *GenericArray::<u8, Fbs>::from_slice(&arr);
        let fe = <P384Scalar as Reduce<U384>>::reduce(U384::from_be_byte_array(ga));
        match p384::NonZeroScalar::new(fe.into()).into_option() {
            Some(nz) => MaybeScalar::from(Scalar::from(nz)),
            None => MaybeScalar::Zero,
        }
    }
}

/// P-384 generator, uncompressed SEC1 encoding.
///
/// Fork addition. The original hardcodes secp256k1's generator as a 65-byte
/// literal; under P-384 that literal is parsed as a P-384 point and fails,
/// because the coordinates belong to a different curve. This is a coupling the
/// earlier audit did not catalogue: not a width, but the curve's own base
/// point, stated as bytes.
///
/// Taken from `p384::ProjectivePoint::GENERATOR` rather than transcribed, for
/// the same reason the curve order was: a 97-byte constant typed by hand is
/// the error class this fork exists to expose.
pub(crate) const GENERATOR_POINT_BYTES: [u8; 97] = [
    0x04, 0xAA, 0x87, 0xCA, 0x22, 0xBE, 0x8B, 0x05, 0x37, 0x8E, 0xB1, 0xC7, 0x1E, 0xF3, 0x20, 0xAD,
    0x74, 0x6E, 0x1D, 0x3B, 0x62, 0x8B, 0xA7, 0x9B, 0x98, 0x59, 0xF7, 0x41, 0xE0, 0x82, 0x54, 0x2A,
    0x38, 0x55, 0x02, 0xF2, 0x5D, 0xBF, 0x55, 0x29, 0x6C, 0x3A, 0x54, 0x5E, 0x38, 0x72, 0x76, 0x0A,
    0xB7, 0x36, 0x17, 0xDE, 0x4A, 0x96, 0x26, 0x2C, 0x6F, 0x5D, 0x9E, 0x98, 0xBF, 0x92, 0x92, 0xDC,
    0x29, 0xF8, 0xF4, 0x1D, 0xBD, 0x28, 0x9A, 0x14, 0x7C, 0xE9, 0xDA, 0x31, 0x13, 0xB5, 0xF0, 0xB8,
    0xC0, 0x0A, 0x60, 0xB1, 0xCE, 0x1D, 0x7E, 0x81, 0x9D, 0x7A, 0x43, 0x1D, 0x7C, 0x90, 0xEA, 0x0E,
    0x5F,
];

impl Point {
    /// P-384 compressed serialization. Fork addition.
    ///
    /// A compressed point is one tag byte plus the field width, so 49 bytes on
    /// P-384 against 33 on secp256k1. The original returns `[u8; 33]` and
    /// unwraps the conversion, which panics on a wider curve rather than
    /// failing cleanly -- the failure mode is worth naming, because a panic in
    /// a serialization path is how a width bug escapes review.
    pub fn serialize(&self) -> [u8; 49] {
        let encoded_point = self.inner.to_encoded_point(true);
        let bytes = encoded_point.as_bytes();
        let mut out = [0u8; 49];
        out.copy_from_slice(bytes);
        out
    }

    /// P-384 X-only serialization. Fork addition.
    ///
    /// A separate method rather than a generic return type, because the x
    /// coordinate is 48 bytes on P-384 and 32 on secp256k1, and callers pattern
    /// match on the array length.
    pub fn serialize_xonly(&self) -> [u8; 48] {
        let x = self.inner.as_affine().x();
        let mut out = [0u8; 48];
        out.copy_from_slice(x.as_slice());
        out
    }

    /// P-384 X-only lift. Fork addition.
    ///
    /// Separate method for the same reason as `serialize_xonly`: the x
    /// coordinate is 48 bytes, and callers pass arrays of that width.
    pub fn lift_x(x_bytes: &[u8; 48]) -> Result<Point, InvalidPointBytes> {
        use p384::elliptic_curve::{
            point::{DecompressPoint, NonIdentity},
            generic_array::GenericArray,
            subtle::Choice,
            Curve,
        };
        // Build the field bytes by copy: generic-array's From is not
        // implemented for a bare array reference. The size type is named
        // explicitly because inference cannot recover it through the alias.
        type Fbs = <p384::NistP384 as Curve>::FieldBytesSize;
        let mut field_bytes: GenericArray<u8, Fbs> = GenericArray::default();
        field_bytes.copy_from_slice(x_bytes);

        // DecompressPoint::decompress takes the parity of y, because an
        // x-coordinate alone does not determine the point. BIP340's convention
        // is even y, so ask for that.
        // Fully qualify: DecompressPoint is parameterised by the curve, and
        // that parameter is not inferable from the call alone.
        let affine = match <p384::AffinePoint as DecompressPoint<p384::NistP384>>::decompress(
            &field_bytes,
            Choice::from(0),
        )
        .into_option()
        {
            Some(a) => a,
            None => return Err(InvalidPointBytes),
        };
        let non_identity = match NonIdentity::new(affine).into_option() {
            Some(n) => n,
            None => return Err(InvalidPointBytes),
        };
        Ok(Point::from(p384::PublicKey::from(non_identity)))
    }
}

impl MaybePoint {
    /// P-384 variant. Fork addition; see `Point::serialize`.
    pub fn serialize(&self) -> [u8; 49] {
        match self {
            Self::Valid(point) => point.serialize(),
            Self::Infinity => [0; 49],
        }
    }

    /// P-384 variant. Fork addition; see `Point::serialize_xonly`.
    pub fn serialize_xonly(&self) -> [u8; 48] {
        match self {
            Self::Valid(point) => point.serialize_xonly(),
            Self::Infinity => [0; 48],
        }
    }
}

/// Fork addition: a 97-byte uncompressed encoding, which is what a P-384
/// point serialises to. The original implements only 33 and 65.
impl TryFrom<&[u8; 97]> for Point {
    type Error = InvalidPointBytes;

    fn try_from(bytes: &[u8; 97]) -> Result<Self, Self::Error> {
        Self::try_from(bytes as &[u8])
    }
}
