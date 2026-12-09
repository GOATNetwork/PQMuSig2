#![cfg(not(any(feature = "p384", feature = "p521")))]

use musig2::secp::{MaybePoint, MaybeScalar, Point, Scalar};
use musig2::{
    aggregate_partial_signatures, sign_partial, verify_partial, AggNonce, BinaryEncoding,
    KeyAggContext, PartialSignature, PubNonce, SecNonce, SecNonceBuilder,
};
use serde_json::Value;

const KEY_SORT: &[u8] = include_bytes!("../src/test_vectors/key_sort_vectors.json");
const KEY_AGG: &[u8] = include_bytes!("../src/test_vectors/key_agg_vectors.json");
const NONCE_GEN: &[u8] = include_bytes!("../src/test_vectors/nonce_gen_vectors.json");
const NONCE_AGG: &[u8] = include_bytes!("../src/test_vectors/nonce_agg_vectors.json");
const SIGN_VERIFY: &[u8] = include_bytes!("../src/test_vectors/sign_verify_vectors.json");
const TWEAK: &[u8] = include_bytes!("../src/test_vectors/tweak_vectors.json");
const SIG_AGG: &[u8] = include_bytes!("../src/test_vectors/sig_agg_vectors.json");

fn hx(v: &Value) -> Vec<u8> {
    base16ct::mixed::decode_vec(v.as_str().unwrap()).unwrap()
}

fn idx(v: &Value) -> Vec<usize> {
    v.as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as usize).collect()
}

fn at(v: &Value, key: &str) -> usize {
    v[key].as_u64().unwrap() as usize
}

fn cases<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = (usize, &'a Value)> {
    v[key].as_array().unwrap().iter().enumerate()
}

fn label(file: &str, kind: &str, i: usize, c: &Value) -> String {
    let comment = c.get("comment").and_then(|x| x.as_str()).unwrap_or("");
    format!("{file} {kind}[{i}] {comment}")
}

fn keys(all: &Value, ids: &[usize]) -> Result<Vec<Point>, String> {
    ids.iter()
        .map(|&i| Point::from_slice(&hx(&all[i])).map_err(|_| format!("pubkey {i} rejected")))
        .collect()
}

fn pubnonces(all: &Value, ids: &[usize]) -> Result<Vec<PubNonce>, String> {
    ids.iter()
        .map(|&i| PubNonce::from_bytes(&hx(&all[i])).map_err(|_| format!("pubnonce {i} rejected")))
        .collect()
}

fn tweaked(
    pubkeys: Vec<Point>,
    tweaks: &Value,
    tweak_ids: &[usize],
    is_xonly: &Value,
) -> Result<KeyAggContext, String> {
    let mut ctx = KeyAggContext::new(pubkeys).map_err(|_| "key aggregation failed".to_string())?;
    for (j, &t) in tweak_ids.iter().enumerate() {
        let tweak = MaybeScalar::from_slice(&hx(&tweaks[t])).map_err(|_| format!("tweak {t} rejected"))?;
        ctx = ctx
            .with_tweak(tweak, is_xonly[j].as_bool().unwrap())
            .map_err(|_| format!("tweak {t} failed"))?;
    }
    Ok(ctx)
}

#[derive(Default)]
struct Failures(Vec<String>);

impl Failures {
    fn expect_ok(&mut self, name: String, result: Result<(), String>) {
        if let Err(e) = result {
            self.0.push(format!("{name}: {e}"));
        }
    }

    fn expect_err<T>(&mut self, name: String, result: Result<T, String>) {
        if result.is_ok() {
            self.0.push(format!("{name}: accepted"));
        }
    }
}

#[test]
fn official_bip327_vectors() {
    let mut f = Failures::default();

    let v: Value = serde_json::from_slice(KEY_SORT).unwrap();
    let mut sorted: Vec<Point> = v["pubkeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| Point::from_slice(&hx(p)).unwrap())
        .collect();
    sorted.sort();
    let got: Vec<Vec<u8>> = sorted.iter().map(|p| p.serialize().to_vec()).collect();
    let want: Vec<Vec<u8>> = v["sorted_pubkeys"].as_array().unwrap().iter().map(hx).collect();
    f.expect_ok("key_sort".into(), if got == want { Ok(()) } else { Err("order differs".into()) });

    let v: Value = serde_json::from_slice(KEY_AGG).unwrap();
    for (i, c) in cases(&v, "valid_test_cases") {
        let result = keys(&v["pubkeys"], &idx(&c["key_indices"])).and_then(|k| {
            let ctx = KeyAggContext::new(k).map_err(|_| "key aggregation failed".to_string())?;
            let q: Point = ctx.aggregated_pubkey();
            if q.serialize_xonly().to_vec() == hx(&c["expected"]) {
                Ok(())
            } else {
                Err("aggregate key differs".into())
            }
        });
        f.expect_ok(label("key_agg", "valid", i, c), result);
    }
    for (i, c) in cases(&v, "error_test_cases") {
        let result = keys(&v["pubkeys"], &idx(&c["key_indices"]))
            .and_then(|k| tweaked(k, &v["tweaks"], &idx(&c["tweak_indices"]), &c["is_xonly"]));
        f.expect_err(label("key_agg", "error", i, c), result);
    }

    let v: Value = serde_json::from_slice(NONCE_GEN).unwrap();
    for (i, c) in cases(&v, "test_cases") {
        let rand: [u8; 32] = hx(&c["rand_"]).try_into().unwrap();
        let pk = Point::from_slice(&hx(&c["pk"])).unwrap();
        let msg = (!c["msg"].is_null()).then(|| hx(&c["msg"]));
        let extra = (!c["extra_in"].is_null()).then(|| hx(&c["extra_in"]));
        let mut builder = if c["sk"].is_null() {
            SecNonceBuilder::from_pubkey(rand, pk)
        } else {
            SecNonceBuilder::from_seckey(rand, Scalar::from_slice(&hx(&c["sk"])).unwrap())
        };
        if !c["aggpk"].is_null() {
            let x: [u8; 32] = hx(&c["aggpk"]).try_into().unwrap();
            builder = builder.with_aggregated_pubkey(Point::lift_x(&x).unwrap());
        }
        if let Some(m) = msg.as_ref() {
            builder = builder.with_message(m);
        }
        if let Some(e) = extra.as_ref() {
            builder = builder.with_extra_input(e);
        }
        let secnonce = builder.build();
        let ok = secnonce.to_bytes().to_vec() == hx(&c["expected_secnonce"])
            && secnonce.public_nonce().to_bytes().to_vec() == hx(&c["expected_pubnonce"]);
        f.expect_ok(
            label("nonce_gen", "case", i, c),
            if ok { Ok(()) } else { Err("secnonce or pubnonce differs".into()) },
        );
    }

    let v: Value = serde_json::from_slice(NONCE_AGG).unwrap();
    for (i, c) in cases(&v, "valid_test_cases") {
        let result = pubnonces(&v["pnonces"], &idx(&c["pnonce_indices"])).and_then(|ns| {
            if AggNonce::sum(&ns).to_bytes().to_vec() == hx(&c["expected"]) {
                Ok(())
            } else {
                Err("aggregate nonce differs".into())
            }
        });
        f.expect_ok(label("nonce_agg", "valid", i, c), result);
    }
    for (i, c) in cases(&v, "error_test_cases") {
        f.expect_err(label("nonce_agg", "error", i, c), pubnonces(&v["pnonces"], &idx(&c["pnonce_indices"])));
    }

    let v: Value = serde_json::from_slice(SIGN_VERIFY).unwrap();
    let sk = Scalar::from_slice(&hx(&v["sk"])).unwrap();
    let msgs: Vec<Vec<u8>> = v["msgs"].as_array().unwrap().iter().map(hx).collect();
    for (i, c) in cases(&v, "valid_test_cases") {
        let result = (|| {
            let k = keys(&v["pubkeys"], &idx(&c["key_indices"]))?;
            let signer = at(c, "signer_index");
            let signer_pk = k[signer];
            let ctx = KeyAggContext::new(k).map_err(|_| "key aggregation failed")?;
            let agg = AggNonce::from_bytes(&hx(&v["aggnonces"][at(c, "aggnonce_index")]))
                .map_err(|_| "aggnonce rejected")?;
            let secnonce = SecNonce::from_bytes(&hx(&v["secnonces"][0])).map_err(|_| "secnonce rejected")?;
            let msg = &msgs[at(c, "msg_index")];
            let psig: PartialSignature =
                sign_partial(&ctx, sk, secnonce, &agg, msg).map_err(|e| format!("sign failed: {e:?}"))?;
            if psig.serialize().to_vec() != hx(&c["expected"]) {
                return Err("partial signature differs".to_string());
            }
            let ns = pubnonces(&v["pnonces"], &idx(&c["nonce_indices"]))?;
            if AggNonce::sum(&ns) != agg {
                return Err("aggregate nonce is not the sum of the pubnonces".into());
            }
            verify_partial(&ctx, psig, &agg, signer_pk, &ns[signer], msg)
                .map_err(|_| "own partial signature does not verify".to_string())
        })();
        f.expect_ok(label("sign_verify", "valid", i, c), result);
    }
    for (i, c) in cases(&v, "sign_error_test_cases") {
        let result = (|| {
            let k = keys(&v["pubkeys"], &idx(&c["key_indices"]))?;
            let ctx = KeyAggContext::new(k).map_err(|_| "key aggregation failed")?;
            let agg = AggNonce::from_bytes(&hx(&v["aggnonces"][at(c, "aggnonce_index")]))
                .map_err(|_| "aggnonce rejected")?;
            let secnonce = SecNonce::from_bytes(&hx(&v["secnonces"][at(c, "secnonce_index")]))
                .map_err(|_| "secnonce rejected")?;
            sign_partial::<PartialSignature>(&ctx, sk, secnonce, &agg, &msgs[at(c, "msg_index")])
                .map_err(|e| format!("{e:?}"))
        })();
        f.expect_err(label("sign_verify", "sign_error", i, c), result);
    }
    for (i, c) in cases(&v, "verify_fail_test_cases") {
        let result = (|| {
            let k = keys(&v["pubkeys"], &idx(&c["key_indices"]))?;
            let signer = at(c, "signer_index");
            let signer_pk = k[signer];
            let ctx = KeyAggContext::new(k).map_err(|_| "key aggregation failed")?;
            let ns = pubnonces(&v["pnonces"], &idx(&c["nonce_indices"]))?;
            let agg = AggNonce::sum(&ns);
            let psig = MaybeScalar::from_slice(&hx(&c["sig"])).map_err(|_| "partial signature rejected")?;
            verify_partial(&ctx, psig, &agg, signer_pk, &ns[signer], &msgs[at(c, "msg_index")])
                .map_err(|_| "verification failed".to_string())
        })();
        f.expect_err(label("sign_verify", "verify_fail", i, c), result);
    }
    for (i, c) in cases(&v, "verify_error_test_cases") {
        let result = keys(&v["pubkeys"], &idx(&c["key_indices"]))
            .and_then(|_| pubnonces(&v["pnonces"], &idx(&c["nonce_indices"])));
        f.expect_err(label("sign_verify", "verify_error", i, c), result);
    }

    let v: Value = serde_json::from_slice(TWEAK).unwrap();
    let sk = Scalar::from_slice(&hx(&v["sk"])).unwrap();
    let msg = hx(&v["msg"]);
    for (i, c) in cases(&v, "valid_test_cases") {
        let result = (|| {
            let k = keys(&v["pubkeys"], &idx(&c["key_indices"]))?;
            let signer = at(c, "signer_index");
            let signer_pk = k[signer];
            let ctx = tweaked(k, &v["tweaks"], &idx(&c["tweak_indices"]), &c["is_xonly"])?;
            let agg = AggNonce::from_bytes(&hx(&v["aggnonce"])).map_err(|_| "aggnonce rejected")?;
            let secnonce = SecNonce::from_bytes(&hx(&v["secnonce"])).map_err(|_| "secnonce rejected")?;
            let psig: PartialSignature =
                sign_partial(&ctx, sk, secnonce, &agg, &msg).map_err(|e| format!("sign failed: {e:?}"))?;
            if psig.serialize().to_vec() != hx(&c["expected"]) {
                return Err("partial signature differs".to_string());
            }
            let ns = pubnonces(&v["pnonces"], &idx(&c["nonce_indices"]))?;
            verify_partial(&ctx, psig, &agg, signer_pk, &ns[signer], &msg)
                .map_err(|_| "own partial signature does not verify".to_string())
        })();
        f.expect_ok(label("tweak", "valid", i, c), result);
    }
    for (i, c) in cases(&v, "error_test_cases") {
        let result = keys(&v["pubkeys"], &idx(&c["key_indices"]))
            .and_then(|k| tweaked(k, &v["tweaks"], &idx(&c["tweak_indices"]), &c["is_xonly"]));
        f.expect_err(label("tweak", "error", i, c), result);
    }

    let v: Value = serde_json::from_slice(SIG_AGG).unwrap();
    let msg = hx(&v["msg"]);
    for (i, c) in cases(&v, "valid_test_cases") {
        let result = (|| {
            let k = keys(&v["pubkeys"], &idx(&c["key_indices"]))?;
            let ctx = tweaked(k, &v["tweaks"], &idx(&c["tweak_indices"]), &c["is_xonly"])?;
            let agg = AggNonce::from_bytes(&hx(&c["aggnonce"])).map_err(|_| "aggnonce rejected")?;
            if AggNonce::sum(&pubnonces(&v["pnonces"], &idx(&c["nonce_indices"]))?) != agg {
                return Err("aggregate nonce is not the sum of the pubnonces".to_string());
            }
            let psigs: Vec<MaybeScalar> = idx(&c["psig_indices"])
                .iter()
                .map(|&j| MaybeScalar::from_slice(&hx(&v["psigs"][j])).unwrap())
                .collect();
            let sig: [u8; 64] = aggregate_partial_signatures(&ctx, &agg, psigs, &msg)
                .map_err(|e| format!("aggregation failed: {e:?}"))?;
            if sig.to_vec() == hx(&c["expected"]) {
                Ok(())
            } else {
                Err("signature differs".into())
            }
        })();
        f.expect_ok(label("sig_agg", "valid", i, c), result);
    }
    for (i, c) in cases(&v, "error_test_cases") {
        let result: Result<Vec<MaybeScalar>, String> = idx(&c["psig_indices"])
            .iter()
            .map(|&j| MaybeScalar::from_slice(&hx(&v["psigs"][j])).map_err(|_| format!("psig {j} rejected")))
            .collect();
        f.expect_err(label("sig_agg", "error", i, c), result);
    }

    assert!(f.0.is_empty(), "BIP-327 vector failures:\n  {}", f.0.join("\n  "));
}

#[test]
fn nonce_encodings_reject_non_canonical_infinity() {
    let g = Point::generator().serialize();
    let zeros = [0u8; 33];
    let mut junk = [0u8; 33];
    junk[5] = 0x42;
    let pair = |a: &[u8], b: &[u8]| [a, b].concat();

    assert!(PubNonce::from_bytes(&pair(&g, &zeros)).is_err());
    assert!(PubNonce::from_bytes(&pair(&g, &junk)).is_err());
    assert!(AggNonce::from_bytes(&pair(&g, &zeros)).is_ok());
    assert!(AggNonce::from_bytes(&pair(&g, &junk)).is_err());
    assert!(PubNonce::from_bytes(&[2u8; 65]).is_err());
    assert!(MaybeScalar::from_slice(&[1u8; 31]).is_err());
}

#[test]
fn empty_key_set_is_an_error() {
    assert!(KeyAggContext::new(Vec::<Point>::new()).is_err());
}

#[test]
fn sum_of_many_points_does_not_overflow() {
    let points = vec![Point::generator(); 3000];
    let sum: MaybePoint = points.into_iter().sum();
    assert_eq!(sum, MaybePoint::from(Scalar::try_from(3000u128).unwrap() * musig2::secp::G));
}

#[cfg(feature = "secp256k1")]
#[test]
fn zero_secp256k1_scalar_converts_without_panicking() {
    assert_eq!(MaybeScalar::from(musig2::secp256k1::Scalar::ZERO), MaybeScalar::Zero);
    assert!(Scalar::try_from(musig2::secp256k1::Scalar::ZERO).is_err());
}

#[test]
fn zero_tweak_is_accepted() {
    let ctx = KeyAggContext::new([Point::generator()]).unwrap();
    assert!(ctx.clone().with_tweak(MaybeScalar::Zero, true).is_ok());
    assert!(ctx.with_tweak(MaybeScalar::Zero, false).is_ok());
}
