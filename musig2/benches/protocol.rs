//! Full-protocol benchmark: key aggregation, nonce exchange, partial signing,
//! verification, and aggregation, for a multi-signer session.
//!
//! The existing `curves.rs` benchmark measures solo signing, which exercises
//! one scalar multiplication and one hash. The protocol has more moving parts:
//! key aggregation hashes the public key list, nonce generation draws and
//! hashes, partial signing does another scalar multiplication plus a hash,
//! verification checks the partial signature, and aggregation combines them.
//!
//! This measures the whole thing, so the cost of a real 2-of-2 session is
//! visible against the curve width.
//!
//! Run with:
//!   cargo bench --features rand
//!   cargo bench --no-default-features --features p384,rand
//!   cargo bench --no-default-features --features p521,rand

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion};
use musig2::secp::{Point, Scalar};
use musig2::{
    aggregate_partial_signatures, sign_partial, verify_partial, AggNonce,
    CompactSignature, KeyAggContext, Keypair, LiftedSignature, PartialSignature,
    PubNonce, SecNonce,
};

/// Build a session once, then measure each stage.
fn bench_session(c: &mut Criterion) {
    let signers = 2;
    let seckeys: Vec<Scalar> = (0..signers)
        .map(|_| Scalar::random(&mut rand::rngs::OsRng))
        .collect();
    let keypairs: Vec<Keypair> = seckeys.iter().map(|sk| Keypair::new(*sk)).collect();
    let pubkeys: Vec<Point> = keypairs.iter().map(|kp| kp.pubkey()).collect();
    let message = b"benchmark message for the full musig2 protocol";

    // Pre-build the key-aggregation context so the benchmark does not include
    // it in every iteration.
    let keyagg = KeyAggContext::new(pubkeys.clone()).expect("key aggregation");

    c.bench_function("key_agg_once", |b| {
        b.iter(|| {
            black_box(
                KeyAggContext::new(pubkeys.clone()).expect("key aggregation")
            )
        })
    });

    c.bench_function("nonce_roundtrip", |b| {
        b.iter(|| {
            // SecNonce::build -> PubNonce -> AggNonce::sum.
            let secnonces: Vec<SecNonce> = keypairs
                .iter()
                .map(|kp| SecNonce::build_with_seckey(&mut rand::rngs::OsRng, *kp).build())
                .collect();
            let pubnonces: Vec<PubNonce> =
                secnonces.iter().map(|sn| sn.public_nonce()).collect();
            let agg = AggNonce::sum(pubnonces.iter());
            black_box(agg)
        })
    });

    c.bench_function("partial_sign_and_verify", |b| {
        b.iter(|| {
            let secnonces: Vec<SecNonce> = keypairs
                .iter()
                .map(|kp| SecNonce::build_with_seckey(&mut rand::rngs::OsRng, *kp).build())
                .collect();
            let pubnonces: Vec<PubNonce> =
                secnonces.iter().map(|sn| sn.public_nonce()).collect();
            let aggnonce = AggNonce::sum(pubnonces.iter());

            let psigs: Vec<PartialSignature> = keypairs
                .iter()
                .zip(secnonces.iter().cloned())
                .map(|(kp, sn)| {
                    sign_partial(&keyagg, *kp, sn, &aggnonce, message)
                        .expect("partial sign")
                })
                .collect();

            for i in 0..signers {
                verify_partial(
                    &keyagg,
                    psigs[i],
                    &aggnonce,
                    pubkeys[i],
                    &pubnonces[i],
                    message,
                )
                .expect("verify partial");
            }
            black_box(psigs)
        })
    });

    c.bench_function("aggregate_and_verify", |b| {
        b.iter(|| {
            let secnonces: Vec<SecNonce> = keypairs
                .iter()
                .map(|kp| SecNonce::build_with_seckey(&mut rand::rngs::OsRng, *kp).build())
                .collect();
            let pubnonces: Vec<PubNonce> =
                secnonces.iter().map(|sn| sn.public_nonce()).collect();
            let aggnonce = AggNonce::sum(pubnonces.iter());

            let psigs: Vec<PartialSignature> = keypairs
                .iter()
                .zip(secnonces.into_iter())
                .map(|(kp, sn)| {
                    sign_partial(&keyagg, *kp, sn, &aggnonce, message)
                        .expect("partial sign")
                })
                .collect();

            let agg: LiftedSignature =
                aggregate_partial_signatures(&keyagg, &aggnonce, psigs, message)
                    .expect("aggregate");
            let compact = CompactSignature::from(agg);
            let agg_pk: Point = keyagg.aggregated_pubkey();
            musig2::verify_single(agg_pk, compact, message).expect("verify");
        })
    });
}

criterion_group!(benches, bench_session);
criterion_main!(benches);