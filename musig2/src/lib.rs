#![doc = include_str!("../README.md")]
#![doc = include_str!("../doc/API.md")]
#![allow(non_snake_case)]
#![warn(missing_docs)]

#[cfg(all(
    not(feature = "secp256k1"),
    not(feature = "k256"),
    not(feature = "p384"),
    not(feature = "p521")
))]
compile_error!(
    "At least one of the `secp256k1`, `k256`, `p384` or `p521` features must be enabled."
);

/// Wire widths for the active curve backend.
///
/// Fork addition. The original states these as literals -- `SEC_NONCE_SIZE =
/// 64`, `PUB_NONCE_SIZE = 66`, `PARTIAL_SIGNATURE_SIZE = 32`,
/// `SCHNORR_SIGNATURE_SIZE = 64` -- which are correct for secp256k1 and wrong
/// for any wider curve. Deriving them from the backend is what lets the
/// protocol layer stop assuming 32 bytes.
///
/// The scalar width is the ceiling of the order's bit length over 8. For
/// secp256k1 and P-384 the order is byte-aligned and the width is exact; for
/// P-521 it is not, and the width overshoots the order by 7 bits, which is a
/// separate problem (see ADVERSARIAL.md).
pub mod widths {
    /// Byte width of a serialized scalar.
    #[cfg(feature = "p384")]
    pub const SCALAR: usize = 48;

    /// P-521: 521 bits rounds up to 66 bytes, overshooting the order by 7 bits.
    /// That overshoot is why key generation must reduce rather than
    /// range-check; see ADVERSARIAL.md.
    #[cfg(feature = "p521")]
    pub const SCALAR: usize = 66;

    #[cfg(all(
        not(feature = "p384"),
        not(feature = "p521"),
        any(feature = "k256", feature = "secp256k1")
    ))]
    pub const SCALAR: usize = 32;

    /// Byte width of a MuSig2 secret nonce: two scalars and the signer's
    /// compressed public key, as BIP-327 encodes it.
    pub const SEC_NONCE: usize = 2 * SCALAR + (1 + SCALAR);

    /// Byte width of a MuSig2 public nonce: two compressed points.
    ///
    /// A compressed point is one tag byte plus the scalar width.
    pub const PUB_NONCE: usize = 2 * (1 + SCALAR);

    /// Byte width of a partial signature: one scalar.
    pub const PARTIAL_SIG: usize = SCALAR;

    /// Byte width of an aggregate signature: R.x and s.
    pub const SIGNATURE: usize = 2 * SCALAR;

    /// Byte width of an X-only public key: one scalar.
    pub const XONLY_PUBKEY: usize = SCALAR;

    /// The hash output width this backend requires.
    ///
    /// Derived from the order, per the IETF hedged-ECDSA draft's
    /// `hlen = 8 * ceil(qlen / 8)`. For secp256k1 that is 32 bytes, which is
    /// what SHA-256 produces; for P-384 it is 48, which SHA-256 cannot supply.
    pub const HASH: usize = SCALAR;

    /// Which hasher this backend needs.
    ///
    /// SHA-256 suffices only when its fixed 32-byte output covers the order.
    pub fn hasher() -> crate::hash::BoxedHasher {
        crate::hash::hasher_for_order(order_bits())
    }

    /// The active backend's order bit length.
    #[cfg(feature = "p384")]
    pub const fn order_bits() -> usize {
        384
    }

    #[cfg(feature = "p521")]
    pub const fn order_bits() -> usize {
        521
    }

    #[cfg(all(
        not(feature = "p384"),
        not(feature = "p521"),
        any(feature = "k256", feature = "secp256k1")
    ))]
    pub const fn order_bits() -> usize {
        256
    }
}

#[macro_use]
mod binary_encoding;

mod bip340;
mod key_agg;
mod key_sort;
mod nonces;
mod rounds;
mod sig_agg;
mod signature;
mod signing;

#[doc = include_str!("../doc/adaptor_signatures.md")]
pub mod adaptor {
    pub use crate::bip340::sign_solo_adaptor as sign_solo;
    pub use crate::bip340::verify_single_adaptor as verify_single;
    pub use crate::sig_agg::aggregate_partial_adaptor_signatures as aggregate_partial_signatures;
    pub use crate::signature::AdaptorSignature;
    pub use crate::signing::sign_partial_adaptor as sign_partial;
    pub use crate::signing::verify_partial_adaptor as verify_partial;
}

pub mod deterministic;
pub mod hash;
pub mod errors;
pub mod tagged_hashes;

pub use binary_encoding::*;
pub use bip340::{sign_solo, verify_single};
pub use key_agg::*;
pub use nonces::*;
pub use rounds::*;
pub use sig_agg::aggregate_partial_signatures;
pub use signature::*;
pub use signing::{
    compute_challenge_hash_tweak, sign_partial, verify_partial, PartialSignature,
    PARTIAL_SIGNATURE_SIZE,
};

#[cfg(test)]
pub(crate) mod testhex;

/// Re-export of the inner types used to represent curve points and scalars.
pub use secp;

#[cfg(feature = "secp256k1")]
pub use secp256k1;

#[cfg(feature = "k256")]
pub use k256;

#[cfg(any(test, feature = "rand"))]
pub use bip340::{verify_batch, BatchVerificationRow};
