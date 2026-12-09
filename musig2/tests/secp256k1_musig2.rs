//! End-to-end MuSig2 protocol test on secp256k1.
//!
//! The counterpart to `p384_musig2.rs`. It runs the same session shape -- key
//! aggregation, two-round nonce exchange, partial signing, aggregation,
//! verification -- on the default backend.
//!
//! Its purpose is to show the abstraction did not change secp256k1 behaviour.
//! The P-384 test proves the protocol survives a curve change; this one proves
//! the original path still works after being rewired through the hash trait.
//!
//! Run with: cargo test --features rand --test secp256k1_musig2

#![cfg(any(feature = "secp256k1", feature = "k256"))]

use musig2::secp::{Point, Scalar};
use musig2::{
    aggregate_partial_signatures, sign_partial, verify_partial, AggNonce,
    CompactSignature, KeyAggContext, LiftedSignature, PartialSignature, PubNonce,
    SecNonce,
};

fn run_session(signers: usize, message: &[u8]) -> Result<(), String> {
    let seckeys: Vec<Scalar> = (0..signers)
        .map(|_| Scalar::random(&mut rand::rngs::OsRng))
        .collect();
    let pubkeys: Vec<Point> = seckeys.iter().map(|sk| sk.base_point_mul()).collect();

    let keyagg_ctx =
        KeyAggContext::new(pubkeys.clone()).map_err(|e| format!("key aggregation: {e}"))?;

    let secnonces: Vec<SecNonce> = seckeys
        .iter()
        .map(|sk| SecNonce::build_with_seckey(&mut rand::rngs::OsRng, *sk).build())
        .collect();
    let pubnonces: Vec<PubNonce> =
        secnonces.iter().map(|sn| sn.public_nonce()).collect();

    let aggnonce = AggNonce::sum(pubnonces.iter());

    let psigs: Vec<PartialSignature> = seckeys
        .into_iter()
        .zip(secnonces.into_iter())
        .enumerate()
        .map(|(i, (sk, sn))| {
            sign_partial(&keyagg_ctx, sk, sn, &aggnonce, message)
                .map_err(|e| format!("sign_partial signer {i}: {e}"))
        })
        .collect::<Result<Vec<_>, String>>()?;

    for i in 0..signers {
        verify_partial(
            &keyagg_ctx,
            psigs[i],
            &aggnonce,
            pubkeys[i],
            &pubnonces[i],
            message,
        )
        .map_err(|e| format!("verify_partial signer {i}: {e}"))?;
    }

    let agg: LiftedSignature = aggregate_partial_signatures(
        &keyagg_ctx,
        &aggnonce,
        psigs.clone(),
        message,
    )
    .map_err(|e| format!("aggregate: {e}"))?;

    let agg_pk: Point = keyagg_ctx.aggregated_pubkey();
    musig2::verify_single(agg_pk, CompactSignature::from(agg), message)
        .map_err(|e| format!("verify_single on aggregate: {e}"))?;

    Ok(())
}

#[test]
fn musig2_two_of_two_on_secp256k1() {
    run_session(2, b"secp256k1 musig2 two-of-two").expect("2-of-2 session failed");
}

#[test]
fn musig2_three_of_three_on_secp256k1() {
    run_session(3, b"secp256k1 musig2 three-of-three").expect("3-of-3 session failed");
}

#[test]
fn musig2_five_of_five_on_secp256k1() {
    run_session(5, b"secp256k1 musig2 five-of-five").expect("5-of-5 session failed");
}

#[test]
fn widths_are_secp256k1() {
    // The defaults must be unchanged from the original crate.
    assert_eq!(musig2::widths::SCALAR, 32);
    assert_eq!(musig2::widths::SEC_NONCE, 97);
    assert_eq!(musig2::widths::PUB_NONCE, 66);
    assert_eq!(musig2::widths::PARTIAL_SIG, 32);
    assert_eq!(musig2::widths::SIGNATURE, 64);
    assert_eq!(musig2::widths::order_bits(), 256);

    // And the public constants must match the original crate's literals.
    assert_eq!(musig2::SEC_NONCE_SIZE, 97);
    assert_eq!(musig2::PUB_NONCE_SIZE, 66);
    assert_eq!(musig2::PARTIAL_SIGNATURE_SIZE, 32);
    assert_eq!(musig2::SCHNORR_SIGNATURE_SIZE, 64);
}

#[test]
fn aggregate_signature_is_64_bytes_on_secp256k1() {
    let seckey = Scalar::random(&mut rand::rngs::OsRng);
    let lifted: LiftedSignature =
        musig2::sign_solo(seckey, b"width check", &mut rand::rngs::OsRng);
    assert_eq!(
        lifted.compact().serialize().len(),
        64,
        "secp256k1 signature should remain 64 bytes"
    );
}