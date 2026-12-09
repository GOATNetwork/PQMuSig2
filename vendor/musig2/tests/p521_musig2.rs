//! End-to-end MuSig2 protocol test on P-521.
//!
//! Run with: cargo test --no-default-features --features p521,rand --test p521_musig2

#![cfg(feature = "p521")]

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
fn musig2_two_of_two_on_p521() {
    run_session(2, b"p521 musig2 two-of-two").expect("2-of-2 session failed");
}

#[test]
fn musig2_three_of_three_on_p521() {
    run_session(3, b"p521 musig2 three-of-three").expect("3-of-3 session failed");
}

#[test]
fn musig2_five_of_five_on_p521() {
    run_session(5, b"p521 musig2 five-of-five").expect("5-of-5 session failed");
}

#[test]
fn aggregate_differs_per_session() {
    // Two sessions over the same message must differ, because the nonces do.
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
