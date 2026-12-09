//! End-to-end MuSig2 protocol test on P-384.
//!
//! The solo-sign test (`p384_e2e.rs`) exercises one signer. This exercises the
//! protocol proper: key aggregation, two-round nonce exchange, partial signing,
//! partial verification, aggregation, and verification under the aggregate
//! public key.
//!
//! This is the test that matters, because it is the path the abstraction had to
//! survive. Every hash in it moves when the curve changes: the key aggregation
//! coefficients, the nonce, the nonce coefficient, and the challenge.
//!
//! Run with:
//!   cargo test --no-default-features --features p384,rand --test p384_musig2

#![cfg(feature = "p384")]

use musig2::secp::{Point, Scalar};
use musig2::{
    aggregate_partial_signatures, sign_partial, verify_partial, AggNonce,
    CompactSignature, KeyAggContext, LiftedSignature, PartialSignature, PubNonce,
    SecNonce,
};

/// Run a full n-of-n MuSig2 session and verify the aggregate.
fn run_session(signers: usize, message: &[u8]) -> Result<(), String> {
    // Each signer holds an independent key.
    let seckeys: Vec<Scalar> = (0..signers)
        .map(|_| Scalar::random(&mut rand::rngs::OsRng))
        .collect();
    let pubkeys: Vec<Point> = seckeys.iter().map(|sk| sk.base_point_mul()).collect();

    // Round 0: key aggregation.
    let keyagg_ctx =
        KeyAggContext::new(pubkeys.clone()).map_err(|e| format!("key aggregation: {e}"))?;

    // Round 1: each signer generates two nonces and publishes the public one.
    let secnonces: Vec<SecNonce> = seckeys
        .iter()
        .map(|sk| SecNonce::build_with_seckey(&mut rand::rngs::OsRng, *sk).build())
        .collect();
    let pubnonces: Vec<PubNonce> =
        secnonces.iter().map(|sn| sn.public_nonce()).collect();

    let aggnonce = AggNonce::sum(pubnonces.iter());

    // Round 2: each signer produces a partial signature. SecNonce is consumed
    // by sign_partial, so iterate rather than index.
    let psigs: Vec<PartialSignature> = seckeys
        .into_iter()
        .zip(secnonces.into_iter())
        .enumerate()
        .map(|(i, (sk, sn))| {
            sign_partial(&keyagg_ctx, sk, sn, &aggnonce, message)
                .map_err(|e| format!("sign_partial signer {i}: {e}"))
        })
        .collect::<Result<Vec<_>, String>>()?;

    // Each partial must verify against its own signer and nonce.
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

    // Aggregate and verify under the aggregate public key.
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
fn musig2_two_of_two_on_p384() {
    run_session(2, b"p384 musig2 two-of-two")
        .expect("2-of-2 session failed");
}

#[test]
fn musig2_three_of_three_on_p384() {
    run_session(3, b"p384 musig2 three-of-three")
        .expect("3-of-3 session failed");
}

#[test]
fn musig2_five_of_five_on_p384() {
    run_session(5, b"p384 musig2 five-of-five")
        .expect("5-of-5 session failed");
}

#[test]
fn aggregate_differs_per_session() {
    // Two sessions over the same message must not produce the same aggregate,
    // because the nonces differ. A deterministic-looking output would suggest
    // the nonce is not entering the hash.
    let seckey = Scalar::random(&mut rand::rngs::OsRng);
    let message = b"same message, different nonces";

    let s1: LiftedSignature =
        musig2::sign_solo(seckey, message, &mut rand::rngs::OsRng);
    let s2: LiftedSignature =
        musig2::sign_solo(seckey, message, &mut rand::rngs::OsRng);

    assert_ne!(
        s1.compact().serialize(),
        s2.compact().serialize(),
        "two sessions produced identical signatures; the nonce is not bound in"
    );
}

#[test]
fn partial_signature_is_48_bytes_on_p384() {
    // A partial signature is one scalar. On P-384 that is 48 bytes, against
    // 32 on secp256k1.
    assert_eq!(musig2::PARTIAL_SIGNATURE_SIZE, 48);
    assert_eq!(musig2::widths::PARTIAL_SIG, 48);
}

#[test]
fn aggregate_signature_is_96_bytes_on_p384() {
    assert_eq!(musig2::SCHNORR_SIGNATURE_SIZE, 96);
    assert_eq!(musig2::widths::SIGNATURE, 96);
}