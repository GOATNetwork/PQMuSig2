#![doc = include_str!("../README.md")]
#![doc = include_str!("../doc/API.md")]

#[cfg(all(not(feature = "secp256k1"), not(feature = "k256"), not(feature = "p384"), not(feature = "p521")))]
compile_error!(
    "At least one of the `secp256k1`, `k256` or `p384` features must be enabled."
);

/// Which curve backend this build targets.
///
/// Fork addition. The original crate had exactly two backends, both secp256k1.
#[cfg(all(feature = "p384", not(feature = "p521")))]
pub type CurveBackend = p384::NistP384;

#[cfg(all(feature = "k256", not(feature = "p384"), not(feature = "p521")))]
pub type CurveBackend = k256::Secp256k1;

#[cfg(feature = "p521")]
pub type CurveBackend = p521::NistP521;

/// The active RustCrypto curve crate, re-exported under one name.
///
/// Fork addition, and the mechanism the switch actually runs on. The original
/// source names `k256::` at 158 sites. Rather than rewrite every one, this
/// binds the name `k256` to whichever crate is active, so the existing code
/// paths compile unchanged against P-384.
///
/// That is a measurement device, not a design. It works only because P-384 and
/// secp256k1 happen to share the `elliptic-curve` trait surface; a backend
/// without those types would not compile here at all.
#[cfg(all(feature = "p384", not(feature = "p521")))]
pub use p384 as k256;

/// P-521 backend, re-exported under the same name so the existing code paths
/// compile unchanged. See the note on the p384 alias for why this is a
/// measurement device rather than a design.
#[cfg(feature = "p521")]
pub use p521 as k256;

mod arithmetic;
mod backend;
pub mod errors;
mod points;
mod scalars;
mod serde;

pub use points::*;
pub use scalars::*;

#[cfg(test)]
mod width_tests;

#[cfg(all(test, feature = "p384"))]
mod p384_tests;

#[cfg(all(test, feature = "p521"))]
mod p521_tests;
