//! End-to-end test: can musig2 sign and verify on P-521?
//!
//! P-521 is the case the width analysis is about: its order is 521 bits, which
//! is not a multiple of 8, so the 66-byte scalar width overshoots the order by
//! 7 bits. Key generation must reduce rather than range-check, or almost every
//! draw is rejected.
//!
//! It also has no point compression, so points serialize to 133 bytes.
//!
//! Run with: cargo test --no-default-features --features p521,rand --test p521_e2e

#![cfg(feature = "p521")]

use musig2::secp::Scalar;
use musig2::LiftedSignature;

#[test]
fn solo_sign_and_verify_on_p521() {
    let seckey = Scalar::random(&mut rand::rngs::OsRng);
    let message = b"p521 end-to-end";

    let lifted: LiftedSignature =
        musig2::sign_solo(seckey, message, &mut rand::rngs::OsRng);
    let sig = musig2::CompactSignature::from(lifted);
    let pubkey = seckey.base_point_mul();

    assert!(
        musig2::verify_single(pubkey, sig, message).is_ok(),
        "solo P-521 signature failed to verify"
    );
}

#[test]
fn wrong_message_is_rejected_on_p521() {
    let seckey = Scalar::random(&mut rand::rngs::OsRng);
    let lifted: LiftedSignature =
        musig2::sign_solo(seckey, b"correct message", &mut rand::rngs::OsRng);
    let sig = musig2::CompactSignature::from(lifted);
    let pubkey = seckey.base_point_mul();

    assert!(
        musig2::verify_single(pubkey, sig, b"wrong message").is_err(),
        "signature verified under the wrong message"
    );
}

#[test]
fn wrong_key_is_rejected_on_p521() {
    let seckey = Scalar::random(&mut rand::rngs::OsRng);
    let other = Scalar::random(&mut rand::rngs::OsRng);
    let lifted: LiftedSignature =
        musig2::sign_solo(seckey, b"message", &mut rand::rngs::OsRng);
    let sig = musig2::CompactSignature::from(lifted);

    assert!(
        musig2::verify_single(other.base_point_mul(), sig, b"message").is_err(),
        "signature verified under the wrong public key"
    );
}

#[test]
fn widths_are_p521() {
    assert_eq!(musig2::widths::SCALAR, 66);
    assert_eq!(musig2::widths::SEC_NONCE, 132);
    assert_eq!(musig2::widths::PARTIAL_SIG, 66);
    assert_eq!(musig2::widths::SIGNATURE, 132);
    assert_eq!(musig2::widths::HASH, 66);
    assert_eq!(musig2::widths::order_bits(), 521);
}

#[test]
fn signature_is_132_bytes_on_p521() {
    let seckey = Scalar::random(&mut rand::rngs::OsRng);
    let lifted: LiftedSignature =
        musig2::sign_solo(seckey, b"width check", &mut rand::rngs::OsRng);
    let compact = musig2::CompactSignature::from(lifted);
    assert_eq!(compact.serialize().len(), musig2::widths::SIGNATURE);
    assert_eq!(compact.serialize().len(), 132, "P-521 signature should be 132 bytes");
}

#[test]
fn hash_width_covers_the_order() {
    // The whole point of the hash abstraction: 32 bytes cannot feed a
    // 521-bit modulus. SHAKE256 at 66 bytes can.
    use musig2::hash::{Hasher, Sha256Hasher, Shake256Hasher};
    assert!(!Sha256Hasher.sufficient_for(521, 32));
    assert!(Shake256Hasher.sufficient_for(521, 66));
    assert_eq!(Shake256Hasher::width_for_order(521), 66);
}
