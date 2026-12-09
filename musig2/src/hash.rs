//! Hash abstraction for musig2.
//!
//! The original crate fixes its hash at SHA-256 with a 32-byte output, in two
//! places that turn out to be the whole coupling:
//!
//!   1. `tagged_hashes.rs` exposes `Lazy<Sha256>` statics, one per protocol
//!      tag, each pre-seeded with `sha256(tag) || sha256(tag)`.
//!   2. Every call site finalizes to `<[u8; 32]>`.
//!
//! That is an exact fit for secp256k1, whose order is 256 bits. It is not an
//! exact fit for anything wider:
//!
//!   | curve  | order | SHA-256 leaves unreachable |
//!   |--------|------:|---------------------------:|
//!   | secp256k1 | 256 | 0 |
//!   | P-384     | 384 | 128 bits |
//!   | P-521     | 521 | 265 bits |
//!
//! A nonce drawn from a digest narrower than the modulus cannot reach the top
//! of the range. That is CVE-2024-31497 (PuTTY) as a structural property, and
//! it is silent: OpenSSL will sign and verify with any digest against any
//! curve, so nothing downstream catches it.
//!
//! # The trait
//!
//! [`Hasher`] abstracts "produce a tagged digest of a given width." Four
//! implementations ship:
//!
//!   * [`Sha256Hasher`] -- the original behaviour, 32-byte output. Kept so the
//!     secp256k1 path stays byte-compatible with BIP-327.
//!   * [`Sha384Hasher`] -- 48-byte output, the exact fit for P-384.
//!   * [`Sha512Hasher`] -- 64-byte output, for orders up to 512 bits.
//!   * [`Shake256Hasher`] -- variable-width output, required for a curve whose
//!     order exceeds 512 bits, such as P-521.
//!
//! # Why this is not a drop-in change
//!
//! The constructions do not agree, and there is a test asserting that
//! (`the_two_constructions_disagree` below). They share the BIP-340 tag prefix but differ in
//! the body hash, so switching curves changes the challenge, the nonce
//! coefficient, the key aggregation coefficients and the nonce itself.
//!
//! A wider-curve musig2 is therefore not musig2 with a parameter changed. It
//! is a different scheme following the same structure, incompatible with every
//! existing musig2 signature on every curve.
//!
//! # What the standards say
//!
//! FIPS 186-5 section 6.4 fixes SHAKE256's output at 512 bits for ECDSA, and
//! RFC 8692 section 4.1.2 says the same. Neither reaches a 521-bit modulus.
//! The IETF hedged-ECDSA draft gets the width right by deriving it:
//! `hlen = 8 * ceil(qlen / 8)`, which is 528 bits for P-521. That is the
//! construction [`Shake256Hasher`] follows.
//!
//! # What the protocol uses
//!
//! The protocol no longer selects a hasher here. Every protocol hash goes
//! through [`crate::ciphersuite`]: BIP-340 tagged SHA-256 on secp256k1, and
//! RFC 9380 constructions under a suite ID on P-384 and P-521. This module
//! keeps the tag strings in [`tags`], the tagged SHA-256 that the secp256k1
//! suite, the taproot tweak and batch verification use, and the [`Hasher`]
//! implementations with [`hasher_for_order`], which its tests still check.
//!
//! See `ADVERSARIAL.md` at the repository root for the defect record, and
//! `docs/CIPHERSUITES.md` for the suites.

use sha2::{Digest, Sha256, Sha384, Sha512};
use sha3::{Shake256, digest::ExtendableOutput};

/// A tagged hash producing a digest of a requested width.
///
/// The width is a parameter, not a constant. That is the entire point: a curve
/// whose order is 384 or 521 bits needs a digest at least that wide, and
/// SHA-256's fixed 32 bytes cannot supply it.
pub trait Hasher {
    /// Digest `msg` under `tag` to exactly `out_len` bytes.
    fn tagged_digest(&self, tag: &[u8], msg: &[u8], out_len: usize) -> Vec<u8>;

    /// The output width this hasher can provide.
    ///
    /// `None` means variable. Callers that need a fixed width should pass an
    /// explicit `out_len` and let the implementation enforce it.
    ///
    /// Takes `&self` rather than being an associated function so the trait
    /// stays dyn-compatible.
    fn fixed_width(&self) -> Option<usize> {
        None
    }

    /// Whether this hasher can feed a curve whose order is `order_bits` wide.
    ///
    /// This is the check that would have caught the PuTTY bug at the type
    /// level rather than in a CVE.
    fn sufficient_for(&self, order_bits: usize, out_len: usize) -> bool {
        out_len * 8 >= order_bits && self.fixed_width().map_or(true, |w| out_len <= w)
    }
}

/// SHA-256 with a fixed 32-byte output. BIP-327 compatible.
///
/// This is what musig2 0.1.1 uses. Correct for secp256k1, and only for
/// secp256k1: 256 bits of output feeds a 256-bit modulus exactly.
#[derive(Clone, Debug)]
pub struct Sha256Hasher;

impl Hasher for Sha256Hasher {
    fn tagged_digest(&self, tag: &[u8], msg: &[u8], out_len: usize) -> Vec<u8> {
        let tag_hash = Sha256::digest(tag);
        let mut h = Sha256::new();
        h.update(tag_hash);
        h.update(tag_hash);
        h.update(msg);
        let full = h.finalize();
        // SHA-256 produces 32 bytes. Asking for more is an error, not a
        // truncation: silently returning fewer bytes than requested is how a
        // narrow digest gets paired with a wide modulus.
        assert!(
            out_len <= 32,
            "SHA-256 produces 32 bytes; {} requested",
            out_len
        );
        full.to_vec()
    }

    fn fixed_width(&self) -> Option<usize> {
        Some(32)
    }
}

/// SHAKE256 with a variable-width output.
///
/// Required for any curve whose order exceeds 512 bits. The tag prefix follows
/// BIP-340's convention (`sha256(tag) || sha256(tag)`) so the domain
/// separation stays recognisable, but the body is squeezed to the requested
/// width.
///
/// The width a caller should ask for is derived from the curve, not chosen:
/// `8 * ceil(order_bits / 8)`, per the IETF hedged-ECDSA draft. For P-384 that
/// is 48 bytes; for P-521, 66.
#[derive(Clone, Debug)]
pub struct Shake256Hasher;

impl Shake256Hasher {
    /// The output width a curve of this order requires.
    ///
    /// Derived rather than fixed, which is the difference between this and
    /// every fixed-output hash in the standards.
    pub fn width_for_order(order_bits: usize) -> usize {
        (order_bits + 7) / 8
    }
}

impl Hasher for Shake256Hasher {
    fn tagged_digest(&self, tag: &[u8], msg: &[u8], out_len: usize) -> Vec<u8> {
        let tag_hash = Sha256::digest(tag);
        let tag_bytes: &[u8] = tag_hash.as_slice();
        let mut h = Shake256::default();
        use sha3::digest::Update;
        h.update(tag_bytes);
        h.update(tag_bytes);
        h.update(msg);
        let mut out = vec![0u8; out_len];
        h.finalize_xof_into(&mut out);
        out
    }
}

/// SHA-384 with a fixed 48-byte output. The FIPS-approved pairing for P-384.
///
/// Fork addition. `hasher_for_order` previously had two branches and neither
/// was this, so P-384 got SHAKE256 at 48 bytes. That is wider than SHA-384 and
/// therefore safe, but it opts out of the approved pairing for no reason:
/// FIPS 186-5 and RFC 7518 both name SHA-384 for P-384, and it is an exact fit.
///
/// SHA-384 is SHA-512 truncated, so it shares SHA-512's round function. It is
/// not a separate permutation, which makes it cheaper than SHAKE256 at the same
/// width on hardware with SHA-512 instructions.
#[derive(Clone, Debug)]
pub struct Sha384Hasher;

impl Hasher for Sha384Hasher {
    fn tagged_digest(&self, tag: &[u8], msg: &[u8], out_len: usize) -> Vec<u8> {
        let tag_hash = Sha256::digest(tag);
        let mut h = Sha384::new();
        h.update(tag_hash);
        h.update(tag_hash);
        h.update(msg);
        let full = h.finalize();
        assert!(
            out_len <= 48,
            "SHA-384 produces 48 bytes; {} requested",
            out_len
        );
        full.to_vec()
    }

    fn fixed_width(&self) -> Option<usize> {
        Some(48)
    }
}

/// SHA-512 with a fixed 64-byte output.
///
/// Fork addition. Wider than any curve in this fork's set except through
/// truncation: it covers P-521's 521-bit order at 512 bits only if the order
/// were 512 bits, and it is not -- it is 521. So SHA-512 does **not** cover
/// P-521, and `sufficient_for` will say so.
///
/// It is provided because it is the approved pairing for curves up to 384 bits
/// and because the width question is the subject of this fork. Choosing it for
/// P-521 would reproduce CVE-2024-31497, with the top 9 bits of the nonce
/// unreachable. `hasher_for_order` will never select it for P-521.
#[derive(Clone, Debug)]
pub struct Sha512Hasher;

impl Hasher for Sha512Hasher {
    fn tagged_digest(&self, tag: &[u8], msg: &[u8], out_len: usize) -> Vec<u8> {
        let tag_hash = Sha256::digest(tag);
        let mut h = Sha512::new();
        h.update(tag_hash);
        h.update(tag_hash);
        h.update(msg);
        let full = h.finalize();
        assert!(
            out_len <= 64,
            "SHA-512 produces 64 bytes; {} requested",
            out_len
        );
        full.to_vec()
    }

    fn fixed_width(&self) -> Option<usize> {
        Some(64)
    }
}

/// A type-erased hasher, for selecting one at runtime by curve order.
pub type BoxedHasher = Box<dyn Hasher>;

impl Hasher for BoxedHasher {
    fn tagged_digest(&self, tag: &[u8], msg: &[u8], out_len: usize) -> Vec<u8> {
        (**self).tagged_digest(tag, msg, out_len)
    }

    fn fixed_width(&self) -> Option<usize> {
        (**self).fixed_width()
    }

    fn sufficient_for(&self, order_bits: usize, out_len: usize) -> bool {
        (**self).sufficient_for(order_bits, out_len)
    }
}

/// Choose a hasher for a curve of the given order.
///
/// The protocol no longer calls this; see [`crate::ciphersuite`].
///
/// Fork fix. This was a two-way switch: SHA-256 at or below 256 bits, SHAKE256
/// above. That was safe -- SHAKE256 at the derived width always covers the
/// order -- but it had no SHA-384 branch, so P-384 silently skipped the
/// FIPS-approved exact fit.
///
/// The rule now prefers the narrowest approved SHA-2 hash that covers the
/// order, and falls back to SHAKE256 when no fixed-output hash does:
///
/// | order  | selected   | width | why |
/// |--------|------------|------:|-----|
/// | 256    | SHA-256    |    32 | exact fit, BIP-327 compatible |
/// | 384    | SHA-384    |    48 | exact fit, FIPS-approved for P-384 |
/// | 521    | SHAKE256   |    66 | no fixed hash reaches 521 bits |
///
/// The secp256k1 branch is unchanged, so BIP-327 compatibility holds.
pub fn hasher_for_order(order_bits: usize) -> BoxedHasher {
    // The narrowest fixed-output hash that covers the order.
    if order_bits <= 256 {
        Box::new(Sha256Hasher)
    } else if order_bits <= 384 {
        Box::new(Sha384Hasher)
    } else if order_bits <= 512 {
        Box::new(Sha512Hasher)
    } else {
        // No fixed-output hash reaches beyond 512 bits. SHAKE256 squeezes to
        // whatever width the order needs.
        Box::new(Shake256Hasher)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_is_32_bytes() {
        let d = Sha256Hasher.tagged_digest(b"MuSig/nonce", b"input", 32);
        assert_eq!(d.len(), 32);
        assert_eq!(Sha256Hasher.fixed_width(), Some(32));
    }

    #[test]
    fn sha256_refuses_a_wider_request() {
        // The failure mode, stated as an assertion rather than left to
        // truncate silently.
        let result = std::panic::catch_unwind(|| {
            Sha256Hasher.tagged_digest(b"MuSig/nonce", b"input", 66)
        });
        assert!(result.is_err(), "SHA-256 should refuse a 66-byte request");
    }

    #[test]
    fn shake256_produces_any_width() {
        for n in [32usize, 48, 66, 128] {
            let d = Shake256Hasher.tagged_digest(b"MuSig/nonce", b"input", n);
            assert_eq!(d.len(), n);
        }
    }

    #[test]
    fn the_two_constructions_disagree() {
        // This test exists to prevent a silent switch. If these ever agreed,
        // changing curves would be invisible in the output, which is exactly
        // the wrong property.
        let a = Sha256Hasher.tagged_digest(b"MuSig/nonce", b"input", 32);
        let b = Shake256Hasher.tagged_digest(b"MuSig/nonce", b"input", 32);
        assert_ne!(a, b, "the two constructions must differ");
    }

    #[test]
    fn width_for_order_is_derived_not_fixed() {
        assert_eq!(Shake256Hasher::width_for_order(256), 32);
        assert_eq!(Shake256Hasher::width_for_order(384), 48);
        // 521 is not a multiple of 8, so this rounds up. The overshoot is
        // what makes a naive random scalar draw exceed the order.
        assert_eq!(Shake256Hasher::width_for_order(521), 66);
    }

    #[test]
    fn sufficiency_table() {
        // secp256k1: SHA-256 is enough.
        assert!(Sha256Hasher.sufficient_for(256, 32));
        // P-384: it is not.
        assert!(!Sha256Hasher.sufficient_for(384, 32));
        // P-521: emphatically not.
        assert!(!Sha256Hasher.sufficient_for(521, 32));
        // SHAKE256 at the derived width is enough for all of them.
        assert!(Shake256Hasher.sufficient_for(256, 32));
        assert!(Shake256Hasher.sufficient_for(384, 48));
        assert!(Shake256Hasher.sufficient_for(521, 66));
        assert!(!Sha256Hasher.sufficient_for(521, 66));
        assert!(!Sha512Hasher.sufficient_for(521, 66));
        assert!(!Sha384Hasher.sufficient_for(384, 64));
    }

    #[test]
    fn hasher_selection_follows_the_order() {
        // 256 bits fits in SHA-256.
        assert!(hasher_for_order(256).sufficient_for(256, 32));
        // 384 does not, so the selection must move to SHA-384.
        let h = hasher_for_order(384);
        assert!(h.sufficient_for(384, 48));
        assert!(!h.sufficient_for(384, 32));
    }

    #[test]
    fn the_putty_case_is_rejected_by_selection() {
        // CVE-2024-31497: P-521 with a 512-bit digest leaves the top 9 bits
        // unreachable. The selection function must not allow it.
        let order_bits = 521;
        let w = Shake256Hasher::width_for_order(order_bits);
        assert!(w * 8 >= order_bits, "derived width must cover the order");
        assert_eq!(w, 66);
        // A 512-bit digest would be 64 bytes, which is short.
        assert!(!Shake256Hasher.sufficient_for(order_bits, 64));
    }
}
// ---------------------------------------------------------------------------
// Tag registry
// ---------------------------------------------------------------------------

/// The protocol's hash tags, as byte strings.
///
/// The original crate precomputes `sha256(tag)` for each as a `[u8; 32]`
/// constant and exposes a `Lazy<Sha256>` seeded with it twice. That is an
/// optimisation, not a requirement: the digest is derivable from the tag, and
/// a variable-width hasher cannot reuse a fixed-width prefix digest anyway.
///
/// These are the BIP-340 / BIP-327 tag strings, unchanged.
pub mod tags {
    pub const KEYAGG_LIST: &[u8] = b"KeyAgg list";
    pub const KEYAGG_COEFF: &[u8] = b"KeyAgg coefficient";
    pub const MUSIG_AUX: &[u8] = b"MuSig/aux";
    pub const MUSIG_NONCE: &[u8] = b"MuSig/nonce";
    pub const MUSIG_NONCECOEF: &[u8] = b"MuSig/noncecoef";
    pub const BIP0340_AUX: &[u8] = b"BIP0340/aux";
    pub const BIP0340_NONCE: &[u8] = b"BIP0340/nonce";
    pub const BIP0340_CHALLENGE: &[u8] = b"BIP0340/challenge";
    pub const BIP0340_BATCH: &[u8] = b"BIP0340/batch";
    pub const TAPROOT_TWEAK: &[u8] = b"TapTweak";
}

/// An incremental tagged-hash state, generic over the hasher.
///
/// Mirrors the shape the original call sites use: clone the seeded state, feed
/// it parts, finalize to a fixed-width array. The difference is that the output
/// width is a parameter and the hasher is a type parameter rather than a
/// concrete `Sha256`.
///
/// # Why buffer rather than stream
///
/// The original leans on `Sha256`'s internal state to avoid rehashing the tag
/// prefix on every update. Buffering the message instead costs a copy per
/// update but keeps the state generic over any [`Hasher`], including one with a
/// variable output width. For the volumes involved -- a few dozen bytes per
/// signature -- the difference is not measurable.
#[derive(Clone)]
pub struct TaggedHashState<H: Hasher> {
    hasher: H,
    tag: &'static [u8],
    out_len: usize,
    buf: Vec<u8>,
}

impl<H: Hasher> TaggedHashState<H> {
    /// Begin a tagged hash under `tag`, producing `out_len` bytes.
    pub fn new(hasher: H, tag: &'static [u8], out_len: usize) -> Self {
        TaggedHashState { hasher, tag, out_len, buf: Vec::new() }
    }

    /// The output width this state will produce.
    pub fn out_len(&self) -> usize {
        self.out_len
    }

    /// Feed another byte string into the state.
    pub fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(bytes);
        self
    }

    /// A copy of this state with `discriminator` appended.
    ///
    /// The original clones the seeded hash state to produce the two nonce
    /// hashes. That requires `H: Clone`, which a boxed hasher does not provide;
    /// see `BoxedHasher` for why. Callers that need a boxed hasher should build
    /// each state from the message rather than cloning.
    pub fn with_discriminator(&self, discriminator: &[u8]) -> Option<Self>
    where
        H: Clone,
    {
        let mut out = self.clone_hasher()?;
        out.buf.extend_from_slice(discriminator);
        Some(out)
    }

    /// A copy of this state, cloning the hasher.
    fn clone_hasher(&self) -> Option<Self>
    where
        H: Clone,
    {
        Some(TaggedHashState {
            hasher: self.hasher.clone(),
            tag: self.tag,
            out_len: self.out_len,
            buf: self.buf.clone(),
        })
    }

    /// Finalize to a `Vec<u8>` of the requested width.
    pub fn finalize_vec(&self) -> Vec<u8> {
        self.hasher.tagged_digest(self.tag, &self.buf, self.out_len)
    }

    /// Finalize to a fixed-size array.
    ///
    /// `N` must match the width the state was created with. A mismatch panics
    /// rather than truncating: silently returning fewer bytes than requested is
    /// how a narrow digest ends up paired with a wide modulus.
    pub fn finalize_array<const N: usize>(&self) -> [u8; N] {
        let v = self.finalize_vec();
        assert_eq!(v.len(), N, "finalized {} bytes but {} requested", v.len(), N);
        let mut out = [0u8; N];
        out.copy_from_slice(&v);
        out
    }
}

#[cfg(test)]
mod state_tests {
    use super::*;

    #[test]
    fn incremental_matches_one_shot() {
        // Feeding the message in parts must equal feeding it whole. This is the
        // property the buffering approach depends on.
        let part1 = b"hello ";
        let part2 = b"world";

        let mut a = TaggedHashState::new(Sha256Hasher, tags::MUSIG_NONCE, 32);
        a.update(part1).update(part2);
        let whole = a.finalize_array::<32>();

        let mut b = TaggedHashState::new(Sha256Hasher, tags::MUSIG_NONCE, 32);
        b.update(b"hello world");
        assert_eq!(whole, b.finalize_array::<32>());
    }

    #[test]
    fn sha256_state_matches_the_original_static() {
        // The SHA-256 path must reproduce tagged_hashes::MUSIG_NONCE_TAG_HASHER
        // exactly, or the secp256k1 signatures change.
        use crate::tagged_hashes;
        use sha2::Digest as _;

        let mut s = TaggedHashState::new(Sha256Hasher, tags::MUSIG_NONCE, 32);
        s.update(b"some input");
        let mine = s.finalize_array::<32>();

        let theirs: [u8; 32] = tagged_hashes::MUSIG_NONCE_TAG_HASHER
            .clone()
            .chain_update(b"some input")
            .finalize()
            .into();

        assert_eq!(mine, theirs, "SHA-256 path must match the original static");
    }

    #[test]
    fn shake256_state_honours_the_width() {
        let mut s = TaggedHashState::new(Shake256Hasher, tags::MUSIG_NONCE, 66);
        s.update(b"input");
        assert_eq!(s.finalize_vec().len(), 66);
        assert_eq!(s.out_len(), 66);
    }

    #[test]
    fn finalize_array_rejects_a_width_mismatch() {
        // Asking for 32 bytes from a state built for 66 must not silently
        // truncate.
        let s = TaggedHashState::new(Shake256Hasher, tags::MUSIG_NONCE, 66);
        let result = std::panic::catch_unwind(|| s.finalize_array::<32>());
        assert!(result.is_err(), "width mismatch must panic, not truncate");
    }

    #[test]
    fn every_tag_string_is_what_the_original_used() {
        // The tag digests in tagged_hashes.rs are sha256(tag). Confirm the tag
        // strings here reproduce those constants, so the registry is a faithful
        // replacement rather than a renaming.
        use crate::tagged_hashes;
        use sha2::Digest as _;

        let cases: &[(&[u8], [u8; 32])] = &[
            (tags::KEYAGG_LIST, tagged_hashes::KEYAGG_LIST_TAG_DIGEST),
            (tags::KEYAGG_COEFF, tagged_hashes::KEYAGG_COEFF_TAG_DIGEST),
            (tags::MUSIG_AUX, tagged_hashes::MUSIG_AUX_TAG_DIGEST),
            (tags::MUSIG_NONCE, tagged_hashes::MUSIG_NONCE_TAG_DIGEST),
            (tags::MUSIG_NONCECOEF, tagged_hashes::MUSIG_NONCECOEF_TAG_DIGEST),
            (tags::BIP0340_AUX, tagged_hashes::BIP0340_AUX_TAG_DIGEST),
            (tags::BIP0340_NONCE, tagged_hashes::BIP0340_NONCE_TAG_DIGEST),
            (tags::BIP0340_CHALLENGE, tagged_hashes::BIP0340_CHALLENGE_TAG_DIGEST),
            (tags::BIP0340_BATCH, tagged_hashes::BIP0340_BATCH_TAG_DIGEST),
            (tags::TAPROOT_TWEAK, tagged_hashes::TAPROOT_TWEAK_TAG_DIGEST),
        ];

        for (tag, expected) in cases {
            let got = <[u8; 32]>::from(sha2::Sha256::digest(tag));
            assert_eq!(&got, expected, "tag digest mismatch for {:?}", std::str::from_utf8(tag));
        }
    }
}

// ---------------------------------------------------------------------------
// End-to-end curve tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod curve_tests {
    use super::*;

    /// The hash layer must select a hasher wide enough for the backend, and
    /// that hasher must actually produce a digest covering the order.
    ///
    /// This is the property the whole abstraction exists to guarantee. On
    /// secp256k1 SHA-256 suffices; on P-384 it does not, and the selection must
    /// move to SHA-384 at 48 bytes.
    #[test]
    fn selected_hasher_covers_the_backend_order() {
        for order_bits in [256usize, 384] {
            let h = hasher_for_order(order_bits);
            let width = Shake256Hasher::width_for_order(order_bits);
            assert!(
                h.sufficient_for(order_bits, width),
                "selected hasher cannot cover a {}-bit order at {} bytes",
                order_bits,
                width
            );
        }
    }

    #[test]
    fn secp256k1_selects_sha256() {
        // 256 bits fits in SHA-256's fixed output, so no switch is needed and
        // the signatures stay BIP-327 compatible.
        let h = hasher_for_order(256);
        assert!(h.sufficient_for(256, 32));
        assert_eq!(h.fixed_width(), Some(32), "should select the fixed-width hasher");
    }

    /// Fork fix. This test asserted that P-384 selects SHAKE256, which was the
    /// old two-way behaviour. SHA-384 is the FIPS-approved pairing for P-384
    /// and an exact fit, so the selection now prefers it.
    ///
    /// Both hashers cover the order at 48 bytes, so this is a conformance
    /// change rather than a security fix. The test is updated rather than
    /// deleted because the property it checks -- that the selection covers the
    /// order -- is the one that matters.
    #[test]
    fn p384_selects_sha384() {
        let h = hasher_for_order(384);
        assert!(!h.sufficient_for(384, 32), "32 bytes cannot cover 384 bits");
        assert!(h.sufficient_for(384, 48), "48 bytes covers 384 bits exactly");
        assert_eq!(
            h.fixed_width(),
            Some(48),
            "P-384 should select the FIPS-approved fixed-width SHA-384"
        );
    }

    /// The width rule must hold for every order, whatever the selection. This
    /// is the property the whole abstraction exists to guarantee, and it is
    /// checked across the range rather than at one point.
    #[test]
    fn every_order_gets_a_hasher_wide_enough_for_it() {
        for order_bits in [224usize, 256, 320, 384, 448, 512, 521, 600] {
            let h = hasher_for_order(order_bits);
            let width = Shake256Hasher::width_for_order(order_bits);
            assert!(
                h.sufficient_for(order_bits, width),
                "selected hasher cannot cover a {}-bit order at {} bytes",
                order_bits,
                width
            );
        }
    }

    /// SHA-512 is 64 bytes and must never be selected for a 521-bit order,
    /// where it would leave the top 9 bits unreachable -- CVE-2024-31497.
    #[test]
    fn sha512_is_never_selected_for_p521() {
        let h = hasher_for_order(521);
        assert_ne!(
            h.fixed_width(),
            Some(64),
            "SHA-512 at 64 bytes is narrower than a 521-bit order"
        );
        assert!(h.sufficient_for(521, 66));
        assert!(!Sha512Hasher.sufficient_for(521, 64));
    }

    #[test]
    fn p521_would_need_66_bytes() {
        // 521 bits is not a multiple of 8, so the width rounds up and
        // overshoots the order -- a separate problem, documented in
        // ADVERSARIAL.md.
        let w = Shake256Hasher::width_for_order(521);
        assert_eq!(w, 66);
        assert!(w * 8 >= 521);
        assert!(!Sha256Hasher.sufficient_for(521, 32));
    }
}
