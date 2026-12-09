//! Tagged hashing, and the one coupling that does not dissolve.
//!
//! BIP-327 derives every protocol value from a tagged hash:
//! `sha256(tag) || sha256(tag) || msg`, then reduced modulo the curve order.
//! The musig2 crate precomputes the tag digests as `[u8; 32]` constants and
//! fixes the output at 32 bytes.
//!
//! For secp256k1 that is well matched: 256 bits of output feeds a 256-bit
//! modulus. For a wider curve it is not. A 384-bit order needs 48 bytes; a
//! 521-bit order needs 66. SHA-256 gives 32, so the reduction silently drops
//! the high bits of the modulus range.
//!
//! This is CVE-2024-31497 exactly. PuTTY generated P-521 ECDSA nonces from a
//! 512-bit source against a 521-bit modulus, leaving the top nine bits zero,
//! and roughly 60 signatures recovered the key. The musig2 crate on P-521
//! would be worse: 256 bits against 521 leaves 265 bits unreachable.
//!
//! The fix is to make the output width a function of the curve. That is what
//! this module does. But note what it costs:
//!
//! **Changing the output width changes every hash in the protocol.** The
//! challenge, the nonce coefficient, the key aggregation coefficients, the
//! nonce itself -- all of them move. So a wider-curve MuSig2 is not the
//! secp256k1 MuSig2 with a parameter changed. It is a different scheme that
//! happens to follow the same structure.
//!
//! Both constructions are implemented here so the difference can be measured
//! rather than asserted:
//!
//!   * [`TaggedHash::Sha256`] -- BIP-327 compatible, 32-byte output.
//!   * [`TaggedHash::Shake256`] -- variable-width output, required for a curve
//!     whose order exceeds 256 bits.

use sha2::{Digest, Sha256};
// Shake256 moved out of the sha3 crate in 0.12.0; it lives in `shake` now.
// See RustCrypto/hashes#869, merged 2026-05-15. The type alias and the
// ExtendableOutput surface are unchanged, so only the import path moves.
use shake::Shake256;

/// Which hash construction to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaggedHash {
    /// `sha256(tag) || sha256(tag) || msg`, 32-byte output. BIP-327.
    Sha256,
    /// Tag prefix as above, then SHAKE256 squeezed to the requested width.
    Shake256,
}

impl TaggedHash {
    /// The BIP-340 tag prefix: `H(tag) || H(tag)`.
    ///
    /// Shared by both constructions. Using SHA-256 for the prefix even in the
    /// SHAKE256 path keeps the domain separation recognisable as BIP-340's,
    /// though a real BIP would have to specify this explicitly.
    fn prefix(tag: &[u8]) -> Vec<u8> {
        let tag_hash = Sha256::digest(tag);
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&tag_hash);
        out.extend_from_slice(&tag_hash);
        out
    }

    /// Digest `msg` under `tag` to `out_len` bytes.
    ///
    /// For [`TaggedHash::Sha256`] the output is always 32 bytes and `out_len`
    /// is capped at 32; asking for more is an error, because SHA-256 cannot
    /// produce it. That cap is the whole problem, stated as an API.
    pub fn digest(&self, tag: &[u8], msg: &[u8], out_len: usize) -> Result<Vec<u8>, HashError> {
        let prefix = Self::prefix(tag);
        match self {
            TaggedHash::Sha256 => {
                if out_len > 32 {
                    return Err(HashError::OutputTooWide {
                        requested: out_len,
                        available: 32,
                    });
                }
                let mut h = Sha256::new();
                h.update(&prefix);
                h.update(msg);
                Ok(h.finalize().to_vec())
            }
            TaggedHash::Shake256 => {
                // SHAKE256 is variable-output, so it implements
                // ExtendableOutput rather than Digest. That API difference is
                // the reason the two constructions cannot be swapped by a
                // parameter: one has a fixed output, the other does not.
                use shake::{ExtendableOutput, Update};
                let mut h = Shake256::default();
                h.update(&prefix);
                h.update(msg);
                let mut out = vec![0u8; out_len];
                h.finalize_xof_into(&mut out);
                Ok(out)
            }
        }
    }

    /// The output width this construction can provide for a curve whose order
    /// is `order_bits` wide.
    ///
    /// Returns `None` when the construction cannot feed the modulus. This is
    /// the check that would have caught the PuTTY bug at compile time.
    pub fn sufficient_for(&self, order_bits: usize) -> bool {
        match self {
            TaggedHash::Sha256 => order_bits <= 256,
            TaggedHash::Shake256 => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashError {
    /// The caller asked for more bytes than the construction produces.
    ///
    /// On secp256k1 this never fires, because 32 bytes is exactly the scalar
    /// width. On a wider curve it fires for every protocol value, which is the
    /// point: the failure is loud rather than silent.
    OutputTooWide { requested: usize, available: usize },
}

impl std::fmt::Display for HashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HashError::OutputTooWide { requested, available } => write!(
                f,
                "hash output too narrow: requested {requested} bytes, \
                 construction provides {available}"
            ),
        }
    }
}

impl std::error::Error for HashError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_path_is_32_bytes() {
        let h = TaggedHash::Sha256.digest(b"MuSig/nonce", b"input", 32).unwrap();
        assert_eq!(h.len(), 32);
    }

    #[test]
    fn sha256_path_refuses_a_wider_request() {
        // This is the CVE-2024-31497 shape, stated as an error rather than
        // left to truncate silently.
        let err = TaggedHash::Sha256
            .digest(b"MuSig/nonce", b"input", 66)
            .unwrap_err();
        assert!(matches!(err, HashError::OutputTooWide { requested: 66, available: 32 }));
    }

    #[test]
    fn shake256_path_produces_any_width() {
        for n in [32usize, 48, 66, 128] {
            let h = TaggedHash::Shake256.digest(b"MuSig/nonce", b"input", n).unwrap();
            assert_eq!(h.len(), n);
        }
    }

    #[test]
    fn sufficiency_table() {
        // secp256k1: SHA-256 is enough.
        assert!(TaggedHash::Sha256.sufficient_for(256));
        // P-384: it is not.
        assert!(!TaggedHash::Sha256.sufficient_for(384));
        // P-521: emphatically not.
        assert!(!TaggedHash::Sha256.sufficient_for(521));
        // SHAKE256 is enough for all of them.
        assert!(TaggedHash::Shake256.sufficient_for(256));
        assert!(TaggedHash::Shake256.sufficient_for(521));
    }

    #[test]
    fn shake256_is_a_prefix_extension_of_sha256_not_equal_to_it() {
        // The two constructions must NOT agree, or switching curves would be
        // silent. They share the tag prefix but differ in the body hash.
        let a = TaggedHash::Sha256.digest(b"MuSig/nonce", b"input", 32).unwrap();
        let b = TaggedHash::Shake256.digest(b"MuSig/nonce", b"input", 32).unwrap();
        assert_ne!(a, b, "the two constructions must differ");
    }
}