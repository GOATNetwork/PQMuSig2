//! Performance comparison across curves.
//!
//! Measures what the abstraction costs, and what a wider curve costs. The
//! questions are:
//!
//!   1. Does routing the hash through the trait cost anything on secp256k1?
//!      The abstraction buffers the message instead of streaming into SHA-256's
//!      internal state, so there is a copy per update. For a few dozen bytes
//!      that should be unmeasurable, but "should be" is not a measurement.
//!
//!   2. What does P-384 cost relative to secp256k1? Signing and verification
//!      both scale with scalar width, and P-384's scalars are 1.5x wider.
//!
//!   3. Does the variable-width hasher cost more than the fixed one? SHAKE256
//!      and SHA-256 are different permutations; the comparison is informative
//!      but not apples-to-apples, and is labelled as such below.
//!
//! Run with:
//!   cargo bench                          # secp256k1
//!   cargo bench --no-default-features --features p384,rand

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion};
use musig2::secp::Scalar;

/// Solo sign and verify, the smallest path that exercises the hash layer.
fn bench_solo(c: &mut Criterion) {
    let seckey = Scalar::random(&mut rand::rngs::OsRng);
    let message = b"benchmark message for musig2 curve comparison";
    let keypair = musig2::Keypair::new(seckey);
    let pubkey = keypair.pubkey();

    c.bench_function("sign_solo", |b| {
        b.iter(|| {
            let lifted: musig2::LiftedSignature =
                musig2::sign_solo(keypair, message, &mut rand::rngs::OsRng);
            black_box(lifted)
        })
    });

    c.bench_function("verify_single", |b| {
        let lifted: musig2::LiftedSignature =
            musig2::sign_solo(seckey, message, &mut rand::rngs::OsRng);
        let sig = musig2::CompactSignature::from(lifted);
        b.iter(|| {
            musig2::verify_single(pubkey, sig, message)
                .expect("signature should verify")
        })
    });
}

/// The hash layer in isolation: how much does the trait cost?
fn bench_hash(c: &mut Criterion) {
    use musig2::hash::{Hasher, Sha256Hasher, Shake256Hasher};

    let msg = b"the message fed to the tagged hash";

    c.bench_function("hash_sha256_32", |b| {
        b.iter(|| {
            let h = Sha256Hasher;
            black_box(h.tagged_digest(b"MuSig/nonce", msg, 32))
        })
    });

    c.bench_function("hash_shake256_48", |b| {
        b.iter(|| {
            let h = Shake256Hasher;
            black_box(h.tagged_digest(b"MuSig/nonce", msg, 48))
        })
    });

    c.bench_function("hash_shake256_66", |b| {
        b.iter(|| {
            let h = Shake256Hasher;
            black_box(h.tagged_digest(b"MuSig/nonce", msg, 66))
        })
    });

    // The boxed path, which is what the protocol layer uses when the hasher is
    // selected by curve order rather than named directly.
    c.bench_function("hash_boxed_dispatch", |b| {
        let h = musig2::hash::hasher_for_order(musig2::widths::order_bits());
        b.iter(|| black_box(h.tagged_digest(b"MuSig/nonce", msg, musig2::widths::HASH)))
    });
}

/// Key aggregation, which hashes the public key list.
fn bench_key_agg(c: &mut Criterion) {
    use musig2::secp::Point;

    let keys: Vec<Point> = (0..4)
        .map(|_| Scalar::random(&mut rand::rngs::OsRng).base_point_mul())
        .collect();

    c.bench_function("key_agg_4", |b| {
        b.iter(|| {
            musig2::KeyAggContext::new(keys.clone()).expect("aggregation should succeed")
        })
    });
}

criterion_group!(benches, bench_solo, bench_hash, bench_key_agg);
criterion_main!(benches);