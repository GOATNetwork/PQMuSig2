#![cfg(any(feature = "p384", feature = "p521"))]

use musig2::ciphersuite::{dst, TaggedHash, ID};
use musig2::hash::tags;
use musig2::secp::{MaybeScalar, Point, Scalar};
use musig2::{
    aggregate_partial_signatures, compute_challenge_hash_tweak, sign_partial, sign_solo,
    verify_single, AggNonce, BinaryEncoding, KeyAggContext, LiftedSignature, NonceSeed,
    PartialSignature, PubNonce, SecNonceBuilder,
};
use serde_json::Value;

#[cfg(feature = "p384")]
const VECTORS: &[u8] = include_bytes!("../src/test_vectors/suite_p384_vectors.json");
#[cfg(feature = "p521")]
const VECTORS: &[u8] = include_bytes!("../src/test_vectors/suite_p521_vectors.json");

const TAGS: [&[u8]; 8] = [
    tags::KEYAGG_LIST,
    tags::KEYAGG_COEFF,
    tags::MUSIG_AUX,
    tags::MUSIG_NONCE,
    tags::MUSIG_NONCECOEF,
    tags::BIP0340_AUX,
    tags::BIP0340_NONCE,
    tags::BIP0340_CHALLENGE,
];

fn vectors() -> Value {
    serde_json::from_slice(VECTORS).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    base16ct::mixed::decode_vec(v.as_str().unwrap()).unwrap()
}

fn opt_hx(v: &Value) -> Option<Vec<u8>> {
    if v.is_null() {
        None
    } else {
        Some(hx(v))
    }
}

fn tag(name: &Value) -> &'static [u8] {
    let name = name.as_str().unwrap().as_bytes();
    TAGS.into_iter().find(|t| *t == name).unwrap()
}

fn scalar(v: &Value) -> Scalar {
    Scalar::from_slice(&hx(v)).unwrap()
}

fn seed(v: &Value) -> NonceSeed {
    NonceSeed(hx(v).try_into().unwrap())
}

fn point(v: &Value) -> Point {
    Point::from_slice(&hx(v)).unwrap()
}

fn lift_x(v: &Value) -> Point {
    Point::from_slice(&[&[2u8][..], &hx(v)].concat()).unwrap()
}

fn context(pubkeys: &[Point], tweaks: &Value, is_xonly: &Value) -> KeyAggContext {
    let mut ctx = KeyAggContext::new(pubkeys.iter().copied()).unwrap();
    for (t, x) in tweaks.as_array().unwrap().iter().zip(is_xonly.as_array().unwrap()) {
        ctx = ctx.with_tweak(scalar(t), x.as_bool().unwrap()).unwrap();
    }
    ctx
}

#[test]
fn suite_id_and_dsts() {
    let v = vectors();
    assert_eq!(ID, v["suite"].as_str().unwrap());
    for t in TAGS {
        let name = std::str::from_utf8(t).unwrap();
        assert_eq!(dst(t), hx(&v["dsts"][name]), "{name}");
    }
}

#[test]
fn hashes() {
    let v = vectors();
    for (i, c) in v["hash"].as_array().unwrap().iter().enumerate() {
        let mut h = TaggedHash::new(tag(&c["tag"]));
        h.update(&hx(&c["msg"]));
        assert_eq!(h.to_bytes().to_vec(), hx(&c["bytes"]), "hash[{i}] bytes");
        assert_eq!(h.to_scalar().serialize().to_vec(), hx(&c["scalar"]), "hash[{i}] scalar");
    }
}

#[test]
fn key_agg() {
    let v = vectors();
    let pubkeys: Vec<Point> = v["pubkeys"].as_array().unwrap().iter().map(point).collect();
    for (sk, pk) in v["sk"].as_array().unwrap().iter().zip(&pubkeys) {
        assert_eq!(scalar(sk).base_point_mul(), *pk);
    }
    for (i, c) in v["key_agg"].as_array().unwrap().iter().enumerate() {
        let keys: Vec<Point> = c["key_indices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|j| pubkeys[j.as_u64().unwrap() as usize])
            .collect();
        let ctx = KeyAggContext::new(keys.iter().copied()).unwrap();
        for (pk, a) in keys.iter().zip(c["coefficients"].as_array().unwrap()) {
            assert_eq!(
                ctx.key_coefficient(*pk).unwrap().serialize().to_vec(),
                hx(a),
                "key_agg[{i}] coefficient"
            );
        }
        let q: Point = ctx.aggregated_pubkey();
        assert_eq!(q.serialize().to_vec(), hx(&c["expected"]), "key_agg[{i}]");
    }
}

#[test]
fn nonce_gen() {
    let v = vectors();
    for (i, c) in v["nonce_gen"].as_array().unwrap().iter().enumerate() {
        let msg = opt_hx(&c["msg"]);
        let extra = opt_hx(&c["extra_in"]);
        let mut builder = match c["sk"].is_null() {
            true => SecNonceBuilder::from_pubkey(seed(&c["rand_"]), point(&c["pk"])),
            false => SecNonceBuilder::from_seckey(seed(&c["rand_"]), scalar(&c["sk"])),
        };
        if !c["aggpk"].is_null() {
            builder = builder.with_aggregated_pubkey(lift_x(&c["aggpk"]));
        }
        if let Some(msg) = &msg {
            builder = builder.with_message(msg);
        }
        if let Some(extra) = &extra {
            builder = builder.with_extra_input(extra);
        }
        let secnonce = builder.build();
        assert_eq!(secnonce.to_bytes().to_vec(), hx(&c["expected_secnonce"]), "nonce_gen[{i}] secnonce");
        assert_eq!(
            secnonce.public_nonce().to_bytes().to_vec(),
            hx(&c["expected_pubnonce"]),
            "nonce_gen[{i}] pubnonce"
        );
    }
}

#[test]
fn sign() {
    let v = vectors();
    let sks: Vec<Scalar> = v["sk"].as_array().unwrap().iter().map(scalar).collect();
    for (i, c) in v["sign"].as_array().unwrap().iter().enumerate() {
        let signers: Vec<usize> = c["signer_indices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|j| j.as_u64().unwrap() as usize)
            .collect();
        let pubkeys: Vec<Point> = signers.iter().map(|&j| sks[j].base_point_mul()).collect();
        let ctx = context(&pubkeys, &c["tweaks"], &c["is_xonly"]);
        let aggpk: Point = ctx.aggregated_pubkey();
        assert_eq!(aggpk.serialize_xonly().to_vec(), hx(&c["aggpk"]), "sign[{i}] aggpk");

        let msg = hx(&c["msg"]);
        let secnonces: Vec<_> = signers
            .iter()
            .zip(c["rand_"].as_array().unwrap())
            .map(|(&j, r)| {
                SecNonceBuilder::from_seckey(seed(r), sks[j])
                    .with_aggregated_pubkey(aggpk)
                    .with_message(&msg)
                    .build()
            })
            .collect();
        let pubnonces: Vec<PubNonce> = secnonces.iter().map(|n| n.public_nonce()).collect();
        for (n, expected) in pubnonces.iter().zip(c["pubnonces"].as_array().unwrap()) {
            assert_eq!(n.to_bytes().to_vec(), hx(expected), "sign[{i}] pubnonce");
        }

        let aggnonce = AggNonce::sum(&pubnonces);
        assert_eq!(aggnonce.to_bytes().to_vec(), hx(&c["aggnonce"]), "sign[{i}] aggnonce");
        let b: MaybeScalar = aggnonce.nonce_coefficient(aggpk, &msg);
        assert_eq!(b.serialize().to_vec(), hx(&c["b"]), "sign[{i}] b");
        let r: Point = aggnonce.final_nonce(b);
        assert_eq!(r.serialize_xonly().to_vec(), hx(&c["final_nonce"]), "sign[{i}] R");
        let e: MaybeScalar = compute_challenge_hash_tweak(&r.serialize_xonly(), &aggpk, &msg);
        assert_eq!(e.serialize().to_vec(), hx(&c["e"]), "sign[{i}] e");

        let psigs: Vec<PartialSignature> = signers
            .iter()
            .zip(secnonces)
            .map(|(&j, secnonce)| sign_partial(&ctx, sks[j], secnonce, &aggnonce, &msg).unwrap())
            .collect();
        for (p, expected) in psigs.iter().zip(c["partial_sigs"].as_array().unwrap()) {
            assert_eq!(p.serialize().to_vec(), hx(expected), "sign[{i}] partial signature");
        }

        let sig: LiftedSignature = aggregate_partial_signatures(&ctx, &aggnonce, psigs, &msg).unwrap();
        assert_eq!(sig.to_bytes().to_vec(), hx(&c["expected"]), "sign[{i}]");
        verify_single(aggpk, sig, &msg).unwrap();
    }
}

#[test]
fn sign_solo_vectors() {
    let v = vectors();
    for (i, c) in v["sign_solo"].as_array().unwrap().iter().enumerate() {
        let sk = scalar(&c["sk"]);
        let msg = hx(&c["msg"]);
        assert_eq!(sk.base_point_mul().serialize_xonly().to_vec(), hx(&c["pk"]), "sign_solo[{i}] pk");
        let sig: LiftedSignature = sign_solo(sk, &msg, seed(&c["aux_rand"]));
        assert_eq!(sig.to_bytes().to_vec(), hx(&c["expected"]), "sign_solo[{i}]");
        verify_single(lift_x(&c["pk"]), sig, &msg).unwrap();
    }
}
