//! The hash suite each curve backend signs with.
//!
//! Every protocol hash produces one of two things: a byte string one scalar
//! wide, or a scalar. A suite fixes how each is computed.
//!
//! | Suite [`ID`] | Curve | Byte output | Scalar output |
//! |---|---|---|---|
//! | `BIP327` | secp256k1 | BIP-340 tagged SHA-256, 32 bytes | the same, reduced mod `n` |
//! | `PQMuSig2-P384-SHA384-v0` | P-384 | `expand_message_xmd` with SHA-384, 48 bytes | `hash_to_field`, 72 bytes reduced mod `n` |
//! | `PQMuSig2-P521-SHAKE256-v0` | P-521 | `expand_message_xof` with SHAKE256, 66 bytes | `hash_to_field`, 98 bytes reduced mod `n` |
//!
//! The secp256k1 suite is BIP-327 unchanged, and its ID is never hashed. The
//! wide suites are RFC 9380 constructions under the domain separation tag
//! `ID || "/" || tag`, where `tag` is one of the protocol tags in
//! [`crate::hash::tags`]. Their scalar outputs use RFC 9380's length
//! `L = ceil((ceil(log2(n)) + k) / 8)`, so the bias of the reduction is below
//! `2^-k` at the curve's security level `k`.
//!
//! `docs/CIPHERSUITES.md` at the repository root specifies the suites, and
//! `musig2/reference/suites.py` is an independent implementation that generates
//! their test vectors.

use secp::MaybeScalar;

use crate::widths;

pub use suite::ID;

/// The domain separation tag a wide suite hashes `tag` under: `ID || "/" || tag`.
pub fn dst(tag: &[u8]) -> Vec<u8> {
    [ID.as_bytes(), b"/", tag].concat()
}

/// A protocol hash under the active suite, fed incrementally.
#[derive(Clone, Debug)]
pub struct TaggedHash {
    tag: &'static [u8],
    msg: Vec<u8>,
}

impl TaggedHash {
    /// Begin a hash under one of the protocol tags in [`crate::hash::tags`].
    pub fn new(tag: &'static [u8]) -> Self {
        TaggedHash { tag, msg: Vec::new() }
    }

    /// Append `bytes` to the message.
    pub fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.msg.extend_from_slice(bytes);
        self
    }

    /// Finalize to a byte string one scalar wide.
    pub fn to_bytes(&self) -> [u8; widths::HASH] {
        suite::hash_to_bytes(self.tag, &self.msg)
    }

    /// Finalize to a scalar.
    pub fn to_scalar(&self) -> MaybeScalar {
        suite::hash_to_scalar(self.tag, &self.msg)
    }
}

#[cfg(all(
    not(feature = "p384"),
    not(feature = "p521"),
    any(feature = "k256", feature = "secp256k1")
))]
mod suite {
    use super::{widths, MaybeScalar};
    use crate::hash::{Sha256Hasher, TaggedHashState};

    /// The active suite's ID.
    pub const ID: &str = "BIP327";

    pub fn hash_to_bytes(tag: &'static [u8], msg: &[u8]) -> [u8; widths::HASH] {
        let mut state = TaggedHashState::new(Sha256Hasher, tag, widths::HASH);
        state.update(msg);
        state.finalize_array()
    }

    pub fn hash_to_scalar(tag: &'static [u8], msg: &[u8]) -> MaybeScalar {
        MaybeScalar::reduce_from(&hash_to_bytes(tag, msg))
    }
}

#[cfg(feature = "p384")]
mod suite {
    use super::{dst, widths, MaybeScalar};
    use p384::elliptic_curve::hash2curve::{hash_to_field, ExpandMsg, ExpandMsgXmd, Expander};

    type Expand = ExpandMsgXmd<sha2::Sha384>;

    /// The active suite's ID.
    pub const ID: &str = "PQMuSig2-P384-SHA384-v0";

    pub fn hash_to_bytes(tag: &'static [u8], msg: &[u8]) -> [u8; widths::HASH] {
        let dst = dst(tag);
        let dsts = [dst.as_slice()];
        let mut out = [0u8; widths::HASH];
        Expand::expand_message(&[msg], &dsts, out.len())
            .expect("expand_message_xmd accepts a 48-byte output and a short DST")
            .fill_bytes(&mut out);
        out
    }

    pub fn hash_to_scalar(tag: &'static [u8], msg: &[u8]) -> MaybeScalar {
        let dst = dst(tag);
        let dsts = [dst.as_slice()];
        let mut out = [p384::Scalar::ZERO];
        hash_to_field::<Expand, p384::Scalar>(&[msg], &dsts, &mut out)
            .expect("hash_to_field accepts a 72-byte expansion and a short DST");
        MaybeScalar::from(out[0])
    }
}

#[cfg(feature = "p521")]
mod suite {
    use super::{dst, widths, MaybeScalar};
    use p521::elliptic_curve::hash2curve::{hash_to_field, ExpandMsg, ExpandMsgXof, Expander};

    type Expand = ExpandMsgXof<sha3::Shake256>;

    /// The active suite's ID.
    pub const ID: &str = "PQMuSig2-P521-SHAKE256-v0";

    pub fn hash_to_bytes(tag: &'static [u8], msg: &[u8]) -> [u8; widths::HASH] {
        let dst = dst(tag);
        let dsts = [dst.as_slice()];
        let mut out = [0u8; widths::HASH];
        Expand::expand_message(&[msg], &dsts, out.len())
            .expect("expand_message_xof accepts a 66-byte output and a short DST")
            .fill_bytes(&mut out);
        out
    }

    pub fn hash_to_scalar(tag: &'static [u8], msg: &[u8]) -> MaybeScalar {
        let dst = dst(tag);
        let dsts = [dst.as_slice()];
        let mut out = [p521::Scalar::ZERO];
        hash_to_field::<Expand, p521::Scalar>(&[msg], &dsts, &mut out)
            .expect("hash_to_field accepts a 98-byte expansion and a short DST");
        MaybeScalar::from(out[0])
    }
}
