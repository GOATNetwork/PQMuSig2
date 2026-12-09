//! Curve-generic MuSig2 primitives: what retargeting actually requires.
//!
//! The original musig2 0.1.1 (the crate BitVM2 uses) hardcodes secp256k1 in
//! five places. This fork tests which of those dissolve when the curve is a
//! type parameter, and which do not.
//!
//!   1. `secp`'s only two features are `secp256k1` and `k256`, both the same
//!      256-bit curve. No P-384 or P-521 feature exists.
//!   2. The curve order is a `[u8; 32]` literal; `Scalar` wraps
//!      `k256::NonZeroScalar` directly.
//!   3. Wire sizes are literals: `SEC_NONCE_SIZE = 64`, `PUB_NONCE_SIZE = 66`,
//!      `PARTIAL_SIGNATURE_SIZE = 32`, `SCHNORR_SIGNATURE_SIZE = 64`.
//!   4. The nonce hash is SHA-256 fixed at 32 bytes, with precomputed tag
//!      digests. On a 521-bit order the top 265 bits of the nonce range are
//!      unreachable -- CVE-2024-31497 as a structural property.
//!   5. Point serialization is `[u8; 33]`.
//!
//! Items 1, 3 and 5 dissolve: `elliptic-curve` abstracts the order, the scalar
//! type and the point encoding. Item 4 does not, and `hash.rs` is where that
//! lives. Item 2 dissolves only partially, because the scalar width still has
//! to be derived rather than declared.

pub mod hash;

pub use hash::{HashError, TaggedHash};

// elliptic-curve 0.14 replaced generic-array with the `array` crate, and
// already exposes CompressedPoint<C> as an alias. Going through the alias
// removes the need to name the array type at all.
use elliptic_curve::{
    sec1::{CompressedPoint, ModulusSize},
    Curve, PrimeCurve,
};

/// Compressed point size for a curve, in bytes.
///
/// `elliptic-curve` derives this from the curve's field size via
/// `ModulusSize`, and its own documentation names P-521 as a case where the
/// field width is not a multiple of 8. So the unaligned case is handled by the
/// library; this fork only has to reach it.
fn compressed_point_bytes<C>() -> usize
where
    C: Curve + PrimeCurve,
    <C as Curve>::FieldBytesSize: ModulusSize,
{
    // CompressedPoint<C> is `Array<u8, CompressedPointSize<C>>`, and an array
    // has a runtime len(). The alias does the work the GenericArray spelling
    // used to, with the size type no longer needing to be named.
    let a: CompressedPoint<C> = Default::default();
    a.len()
}

/// Derived wire widths for a curve.
///
/// Every value here is computed from the curve's order and point encoding.
/// The original crate states the same six numbers as literals; this is the
/// mechanical half of retargeting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Widths {
    /// Byte length of a serialized scalar. Original: 32.
    pub scalar: usize,
    /// Byte length of a compressed point. Original: 33.
    pub point: usize,
    /// Two scalars. Original: `SEC_NONCE_SIZE = 64`.
    pub sec_nonce: usize,
    /// Two compressed points. Original: `PUB_NONCE_SIZE = 66`.
    pub pub_nonce: usize,
    /// One scalar. Original: `PARTIAL_SIGNATURE_SIZE = 32`.
    pub partial_signature: usize,
    /// R.x and s. Original: `SCHNORR_SIGNATURE_SIZE = 64`.
    pub signature: usize,
    /// The order's bit length.
    pub order_bits: usize,
}

impl Widths {
    /// Derive widths from a curve.
    ///
    /// The point width comes from `CompressedPointSize<C>`, which
    /// `elliptic-curve` derives from the curve's field size. This is the type
    /// that already accounts for curves whose field width is not a multiple of
    /// 8 -- its own docs name P-521 -- so the unaligned case is handled by the
    /// library rather than by this fork.
    pub fn of<C>(order_bits: usize) -> Self
    where
        C: Curve + PrimeCurve,
        <C as Curve>::FieldBytesSize: ModulusSize,
    {
        let scalar = (order_bits + 7) / 8;
        let point = compressed_point_bytes::<C>();
        Widths {
            scalar,
            point,
            sec_nonce: 2 * scalar,
            pub_nonce: 2 * point,
            partial_signature: scalar,
            signature: 2 * scalar,
            order_bits,
        }
    }

    /// Whether the order's bit length is a multiple of 8.
    ///
    /// When false, the scalar width overshoots the order and a naive random
    /// draw lands at or above the order with high probability. secp256k1 and
    /// P-384 are aligned; P-521 is not, and overshoots by 7 bits.
    pub fn order_byte_aligned(&self) -> bool {
        self.order_bits % 8 == 0
    }

    /// Probability a uniform scalar-width draw is at or above the order.
    ///
    /// When the width does not overshoot, exceedance is governed by how close
    /// the order is to 2^order_bits, which for these curves is negligible.
    /// When it overshoots by `slack` bits, the probability is 1 - 2^-slack.
    pub fn p_draw_exceeds_order(&self) -> f64 {
        let slack = self.scalar as i64 * 8 - self.order_bits as i64;
        if slack <= 0 {
            0.0
        } else {
            1.0 - 2f64.powi(-(slack as i32))
        }
    }

    /// Whether a given hash construction can feed this curve's modulus.
    pub fn hash_sufficient_for(&self, h: TaggedHash) -> bool {
        h.sufficient_for(self.order_bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secp256k1_derived_widths_match_the_original_literals() {
        // These six numbers are the literals in musig2 0.1.1. If the derived
        // values disagree, the derivation is wrong.
        let w = Widths::of::<k256::Secp256k1>(256);
        assert_eq!(w.scalar, 32, "scalar: original SEC_NONCE_SIZE/2");
        assert_eq!(w.point, 33, "point: original PUB_NONCE_SIZE/2");
        assert_eq!(w.sec_nonce, 64, "SEC_NONCE_SIZE");
        assert_eq!(w.pub_nonce, 66, "PUB_NONCE_SIZE");
        assert_eq!(w.partial_signature, 32, "PARTIAL_SIGNATURE_SIZE");
        assert_eq!(w.signature, 64, "SCHNORR_SIGNATURE_SIZE");
        assert!(w.order_byte_aligned());
        assert_eq!(w.p_draw_exceeds_order(), 0.0);
    }

    #[test]
    fn p384_derived_widths() {
        let w = Widths::of::<p384::NistP384>(384);
        assert_eq!(w.scalar, 48);
        assert_eq!(w.point, 49);
        assert_eq!(w.sec_nonce, 96);
        assert_eq!(w.pub_nonce, 98);
        assert!(w.order_byte_aligned());
        assert_eq!(w.p_draw_exceeds_order(), 0.0);
    }

    #[test]
    fn p256_derived_widths() {
        let w = Widths::of::<p256::NistP256>(256);
        assert_eq!(w.scalar, 32);
        assert_eq!(w.point, 33);
    }

    #[test]
    fn p521_overshoots_by_seven_bits() {
        // P-521 has no RustCrypto crate with this trait surface, so assert the
        // arithmetic the finding rests on.
        let order_bits = 521;
        let scalar = (order_bits + 7) / 8;
        assert_eq!(scalar, 66);
        assert_ne!(order_bits % 8, 0);
        assert_eq!(scalar * 8 - order_bits, 7);

        let w = Widths {
            scalar, point: 67,
            sec_nonce: 132, pub_nonce: 134,
            partial_signature: 66, signature: 132,
            order_bits,
        };
        assert!(!w.order_byte_aligned());
        // 1 - 2^-7 = 0.9921875
        assert!((w.p_draw_exceeds_order() - 0.9921875).abs() < 1e-9,
                "got {}", w.p_draw_exceeds_order());
    }

    #[test]
    fn hash_sufficiency_by_curve() {
        let k1 = Widths::of::<k256::Secp256k1>(256);
        let p384 = Widths::of::<p384::NistP384>(384);

        // secp256k1: SHA-256 is enough.
        assert!(k1.hash_sufficient_for(TaggedHash::Sha256));
        // P-384: it is not. 384 bits needs 48 bytes; SHA-256 gives 32.
        assert!(!p384.hash_sufficient_for(TaggedHash::Sha256));
        // SHAKE256 is enough for both.
        assert!(k1.hash_sufficient_for(TaggedHash::Shake256));
        assert!(p384.hash_sufficient_for(TaggedHash::Shake256));
    }
}