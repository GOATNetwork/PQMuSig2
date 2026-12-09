use once_cell::sync::Lazy;

#[cfg(not(feature = "secp256k1"))]
use p521::elliptic_curve::point::AffineCoordinates as _;
use p521::elliptic_curve::sec1::ToEncodedPoint as _;

use crate::errors::InvalidPointBytes;
use crate::{MaybePoint, MaybeScalar, Point, Scalar};

/// P-521 scalar construction. Fork addition.
///
/// Reduces rather than range-checks, because a 66-byte draw exceeds the
/// 521-bit order about 99.2% of the time. Reduction by a 528-bit draw has
/// relative bias (2^528 mod n)/2^528, which is negligible.
pub(crate) fn scalar_from_be(bytes: &[u8]) -> Option<Scalar> {
    use p521::elliptic_curve::{generic_array::GenericArray, ops::Reduce, Curve};
    if bytes.len() != SCALAR_BYTES {
        return None;
    }
    type Fbs = <p521::NistP521 as Curve>::FieldBytesSize;
    let arr_ref = GenericArray::<u8, Fbs>::from_slice(bytes);
    // Reduce modulo the group order, not the field prime.
    let s = <p521::Scalar as Reduce<_>>::reduce_bytes(arr_ref);
    p521::NonZeroScalar::new(s.into()).into_option().map(Scalar::from)
}

/// P-521 scalar width. 521 bits is not a multiple of 8, so this rounds up to
/// 66 bytes and overshoots the order by 7 bits. That overshoot is what makes a
/// naive random scalar draw exceed the order about 99.2% of the time; see
/// ADVERSARIAL.md at the repository root.
pub const SCALAR_BYTES: usize = 66;

/// P-521 group order `n`, big-endian, 66 bytes.
///
/// n is a 521-bit prime distinct from the field prime 2^521 - 1. Taken from
/// the p521 crate's ORDER_HEX rather than transcribed.
pub(crate) const CURVE_ORDER_BYTES: [u8; 66] = [
    0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFA, 0x51, 0x86,
    0x87, 0x83, 0xBF, 0x2F, 0x96, 0x6B, 0x7F, 0xCC, 0x01, 0x48, 0xF7, 0x09,
    0xA5, 0xD0, 0x3B, 0xB5, 0xC9, 0xB8, 0x89, 0x9C, 0x47, 0xAE, 0xBB, 0x6F,
    0xB7, 0x1E, 0x91, 0x38, 0x64, 0x09,
];

/// Half the curve order, rounded up. Used for low-s normalisation of signatures.
pub(crate) static SCALAR_HALF_ORDER: Lazy<Scalar> = Lazy::new(|| {
    // P-521: ceil(n/2), derived from the order rather than transcribed. A
    // 521-bit order is odd, so half rounds up to (n+1)/2.
    let p521_half: [u8; 66] = {
        let mut out = CURVE_ORDER_BYTES;
        // Add one, then shift right by one bit.
        let mut carry = 1u8;
        for b in out.iter_mut().rev() {
            let sum = (*b as u16) + carry as u16;
            *b = sum as u8;
            carry = (sum >> 8) as u8;
        }
        // Shift right by one bit, big-endian.
        let mut prev = 0u8;
        for b in out.iter_mut() {
            let new_prev = *b << 7;
            *b = (*b >> 1) | prev;
            prev = new_prev;
        }
        out
    };
    let bytes: &[u8] = &p521_half;
    scalar_from_be(bytes).unwrap()
});

pub(crate) static SCALAR_MAX: Lazy<Scalar> = Lazy::new(|| {
    // n - 1. Subtract one from the last byte; P-521's n ends 0x09,
    // so no borrow is needed.
    let mut b: [u8; 66] = CURVE_ORDER_BYTES;
    let last = b.len() - 1;
    b[last] -= 1;
    scalar_from_be(&b).unwrap()
});

impl Scalar {
    /// P-521 serialization. Fork addition; 66 bytes.
    pub fn serialize(&self) -> [u8; 66] {
        let bytes = self.inner.to_bytes();
        let mut out = [0u8; 66];
        out.copy_from_slice(bytes.as_slice());
        out
    }

    /// P-521 entry point. Fork addition; see the note on the P-384 one.
    pub fn reduce_from(z_bytes: &[u8; 66]) -> Self {
        use p521::elliptic_curve::bigint::{ArrayEncoding as _, NonZero, U576};
        const PAD: usize = 72 - 66;
        let mut order = [0u8; 72];
        order[PAD..].copy_from_slice(&CURVE_ORDER_BYTES);
        let mut z = [0u8; 72];
        z[PAD..].copy_from_slice(z_bytes);
        let modulus = NonZero::new(U576::from_be_slice(&order).wrapping_sub(&U576::ONE)).unwrap();
        let reduced = U576::from_be_slice(&z).rem(&modulus).wrapping_add(&U576::ONE);
        scalar_from_be(&reduced.to_be_byte_array()[PAD..]).unwrap()
    }
}

impl MaybeScalar {
    /// P-521 variant. Fork addition; see `Scalar::serialize`.
    pub fn serialize(&self) -> [u8; 66] {
        match self {
            Self::Valid(scalar) => scalar.serialize(),
            Self::Zero => [0; 66],
        }
    }

    /// P-521 entry point. Fork addition.
    pub fn reduce_from(z_bytes: &[u8; 66]) -> Self {
        Self::reduce_from_p521(z_bytes)
    }

    /// P-521 reduction. Fork addition; see the note on `reduce_from_p384`.
    fn reduce_from_p521(z_bytes: &[u8; 66]) -> Self {
        use p521::elliptic_curve::{generic_array::GenericArray, ops::Reduce, Curve};
        type Fbs = <p521::NistP521 as Curve>::FieldBytesSize;
        let ga = GenericArray::<u8, Fbs>::from_slice(&z_bytes[..]);
        let s = <p521::Scalar as Reduce<_>>::reduce_bytes(ga);
        match p521::NonZeroScalar::new(s.into()).into_option() {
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

        let mut arr = [0u8; 66];
        arr[50..].clone_from_slice(&value.to_be_bytes());

        // As for P-384: a u128 is far below the P-521 order, so the
        // reduction is the identity. This keeps the helper total.
        use p521::elliptic_curve::{
            generic_array::GenericArray,
            ops::Reduce,
            Curve,
        };
        type Fbs = <p521::NistP521 as Curve>::FieldBytesSize;
        let ga = GenericArray::<u8, Fbs>::from_slice(&arr);
        let s = <p521::Scalar as Reduce<_>>::reduce_bytes(ga);
        match p521::NonZeroScalar::new(s.into()).into_option() {
            Some(nz) => MaybeScalar::from(Scalar::from(nz)),
            None => MaybeScalar::Zero,
        }
    }
}

/// P-521 generator, uncompressed SEC1 encoding.
///
/// Fork addition. 133 bytes, against 65 for secp256k1 and 97 for P-384.
///
/// The `p521` crate sets `PointCompression = false`, so its `EncodedPoint`
/// emits the uncompressed form by default. That is a crate default, not a
/// property of the curve: P-521's field prime is 2^521 - 1, which is 3 mod 4,
/// so SEC1 compressed encoding is available and the crate's own
/// `DecompressPoint` implements it. Verified by round-tripping the generator
/// through a hand-built 67-byte compressed encoding.
///
/// Taken from `p521::ProjectivePoint::GENERATOR` rather than transcribed.
pub(crate) const GENERATOR_POINT_BYTES: [u8; 133] = [
    0x04, 0x00, 0xC6, 0x85, 0x8E, 0x06, 0xB7, 0x04, 0x04, 0xE9, 0xCD, 0x9E, 0x3E, 0xCB, 0x66, 0x23,
    0x95, 0xB4, 0x42, 0x9C, 0x64, 0x81, 0x39, 0x05, 0x3F, 0xB5, 0x21, 0xF8, 0x28, 0xAF, 0x60, 0x6B,
    0x4D, 0x3D, 0xBA, 0xA1, 0x4B, 0x5E, 0x77, 0xEF, 0xE7, 0x59, 0x28, 0xFE, 0x1D, 0xC1, 0x27, 0xA2,
    0xFF, 0xA8, 0xDE, 0x33, 0x48, 0xB3, 0xC1, 0x85, 0x6A, 0x42, 0x9B, 0xF9, 0x7E, 0x7E, 0x31, 0xC2,
    0xE5, 0xBD, 0x66, 0x01, 0x18, 0x39, 0x29, 0x6A, 0x78, 0x9A, 0x3B, 0xC0, 0x04, 0x5C, 0x8A, 0x5F,
    0xB4, 0x2C, 0x7D, 0x1B, 0xD9, 0x98, 0xF5, 0x44, 0x49, 0x57, 0x9B, 0x44, 0x68, 0x17, 0xAF, 0xBD,
    0x17, 0x27, 0x3E, 0x66, 0x2C, 0x97, 0xEE, 0x72, 0x99, 0x5E, 0xF4, 0x26, 0x40, 0xC5, 0x50, 0xB9,
    0x01, 0x3F, 0xAD, 0x07, 0x61, 0x35, 0x3C, 0x70, 0x86, 0xA2, 0x72, 0xC2, 0x40, 0x88, 0xBE, 0x94,
    0x76, 0x9F, 0xD1, 0x66, 0x50,
];

impl Point {
    /// P-521 serialization. Fork addition.
    ///
    /// The `p521` crate's default is uncompressed, at 133 bytes. This fork
    /// compresses instead, to 67 bytes, for two reasons.
    ///
    /// First, compression is available: P-521's field prime is 2^521 - 1, which
    /// is 3 mod 4, so SEC1 compressed encoding works. An earlier revision of
    /// this fork claimed otherwise, on the strength of the crate's
    /// `PointCompression = false`. That flag selects the default form; it says
    /// nothing about whether compression is possible.
    ///
    /// Second, and decisively, the rest of the codebase assumes
    /// `serialize().len() == 1 + SCALAR`. secp256k1 returns 33 = 1 + 32 and
    /// P-384 returns 49 = 1 + 48, both compressed. Returning 133 here broke
    /// that invariant and panicked `PubNonce::to_bytes`, which splits a
    /// 134-byte buffer in half and expects 67-byte points. No test caught it
    /// because no test serializes a `PubNonce`.
    ///
    /// So this is compressed, at 67 bytes, matching the other backends.
    pub fn serialize(&self) -> [u8; 67] {
        let encoded_point = self.inner.to_encoded_point(true);
        let bytes = encoded_point.as_bytes();
        let mut out = [0u8; 67];
        out.copy_from_slice(bytes);
        out
    }

    /// P-521 X-only serialization. Fork addition.
    ///
    /// The x-coordinate is a field element, so the X-only form is 66 bytes.
    /// BIP-340's convention is x-only, which side-steps the compression
    /// question entirely: no parity byte is needed because the verifier
    /// recovers y from the curve equation.
    pub fn serialize_xonly(&self) -> [u8; 66] {
        let x = self.inner.as_affine().x();
        let mut out = [0u8; 66];
        out.copy_from_slice(x.as_slice());
        out
    }

    /// P-521 X-only lift. Fork addition.
    ///
    /// Lifts an x-coordinate to the point with even y. This is a decompression
    /// in disguise, and it works because p = 2^521 - 1 is 3 mod 4, so the
    /// square root is x^((p+1)/4).
    pub fn lift_x(x_bytes: &[u8; 66]) -> Result<Point, InvalidPointBytes> {
        use p521::elliptic_curve::{
            generic_array::GenericArray,
            point::{DecompressPoint, NonIdentity},
            subtle::Choice,
            Curve,
        };
        // Name the size type explicitly: inference cannot recover it through
        // the FieldBytes alias.
        type Fbs = <p521::NistP521 as Curve>::FieldBytesSize;
        let mut field_bytes: GenericArray<u8, Fbs> = GenericArray::default();
        field_bytes.copy_from_slice(x_bytes);

        // Fully qualify: DecompressPoint is parameterised by the curve, which
        // is not inferable from the call alone.
        let affine = match <p521::AffinePoint as DecompressPoint<p521::NistP521>>::decompress(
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
        Ok(Point::from(p521::PublicKey::from(non_identity)))
    }
}

impl MaybePoint {
    /// P-521 variant. Fork addition; see `Point::serialize`. Compressed, 67
    /// bytes, matching the `1 + SCALAR` invariant the other backends hold.
    pub fn serialize(&self) -> [u8; 67] {
        match self {
            Self::Valid(point) => point.serialize(),
            Self::Infinity => [0; 67],
        }
    }

    /// P-521 variant. Fork addition; see `Point::serialize_xonly`.
    pub fn serialize_xonly(&self) -> [u8; 66] {
        match self {
            Self::Valid(point) => point.serialize_xonly(),
            Self::Infinity => [0; 66],
        }
    }
}

/// Fork addition: a 133-byte uncompressed encoding, which is what a P-521
/// point serialises to.
impl TryFrom<&[u8; 133]> for Point {
    type Error = InvalidPointBytes;

    fn try_from(bytes: &[u8; 133]) -> Result<Self, Self::Error> {
        Self::try_from(bytes as &[u8])
    }
}
