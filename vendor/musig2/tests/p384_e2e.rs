//! End-to-end test: can musig2 actually sign and verify on P-384?
//!
//! Compiling is not working. This exercises the real path -- nonce generation,
//! signing, verification -- and checks that the result verifies under the
//! signer's public key, and that a wrong message is rejected.
//!
//! Run with: cargo test --no-default-features --features p384,rand --test p384_e2e

#![cfg(feature = "p384")]

use musig2::secp::Scalar;
use musig2::LiftedSignature;

#[test]
fn solo_sign_and_verify_on_p384() {
    let seckey = Scalar::random(&mut rand::rngs::OsRng);
    let message = b"p384 end-to-end";

    let lifted: LiftedSignature =
        musig2::sign_solo(seckey, message, &mut rand::rngs::OsRng);
    let sig = musig2::CompactSignature::from(lifted);
    let pubkey = seckey.base_point_mul();

    assert!(
        musig2::verify_single(pubkey, sig, message).is_ok(),
        "solo P-384 signature failed to verify"
    );
}

#[test]
fn wrong_message_is_rejected_on_p384() {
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
fn wrong_key_is_rejected_on_p384() {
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
fn widths_are_p384() {
    assert_eq!(musig2::widths::SCALAR, 48);
    assert_eq!(musig2::widths::SEC_NONCE, 145);
    assert_eq!(musig2::widths::PUB_NONCE, 98);
    assert_eq!(musig2::widths::PARTIAL_SIG, 48);
    assert_eq!(musig2::widths::SIGNATURE, 96);
    assert_eq!(musig2::widths::HASH, 48);
    assert_eq!(musig2::widths::order_bits(), 384);
}

#[test]
fn signature_is_96_bytes() {
    let seckey = Scalar::random(&mut rand::rngs::OsRng);
    let lifted: LiftedSignature =
        musig2::sign_solo(seckey, b"width check", &mut rand::rngs::OsRng);
    let compact = musig2::CompactSignature::from(lifted);
    let bytes = compact.serialize();
    assert_eq!(bytes.len(), musig2::widths::SIGNATURE);
    assert_eq!(bytes.len(), 96, "P-384 signature should be 96 bytes");
}
