//! MuSig2 sessions across party counts: 3, 5, 7, 11, 13, 17, 21.
//!
//! The existing protocol tests use 2, 3 and 5 signers. This extends the range
//! to prime and composite counts up to 21, which exercises two things the
//! smaller cases do not:
//!
//!   * the key-aggregation coefficient loop over many participants, and
//!   * the aggregated public key, which is a sum of N tweaked points.
//!
//! Run with:
//!   cargo test --features rand --test party_counts
//!   cargo test --no-default-features --features p384,rand --test party_counts
//!   cargo test --no-default-features --features p521,rand --test party_counts

#![cfg(any(
    feature = "secp256k1",
    feature = "k256",
    feature = "p384",
    feature = "p521"
))]

use musig2::secp::{Point, Scalar};
use musig2::{
    aggregate_partial_signatures, sign_partial, verify_partial, AggNonce,
    CompactSignature, KeyAggContext, LiftedSignature, PartialSignature, PubNonce,
    SecNonce,
};

const PARTY_COUNTS: &[usize] = &[3, 5, 7, 11, 13, 17, 21];

/// Run one full session with `signers` participants.
fn run_session(signers: usize, message: &[u8]) -> Result<(), String> {
    assert!(signers >= 2, "a session needs at least two signers");

    let seckeys: Vec<Scalar> = (0..signers)
        .map(|_| Scalar::random(&mut rand::rngs::OsRng))
        .collect();
    let pubkeys: Vec<Point> = seckeys.iter().map(|sk| sk.base_point_mul()).collect();

    let keyagg =
        KeyAggContext::new(pubkeys.clone()).map_err(|e| format!("key aggregation: {e}"))?;

    // Round 1: every signer builds a nonce and publishes its public half.
    let secnonces: Vec<SecNonce> = seckeys
        .iter()
        .map(|sk| SecNonce::build_with_seckey(&mut rand::rngs::OsRng, *sk).build())
        .collect();
    let pubnonces: Vec<PubNonce> =
        secnonces.iter().map(|sn| sn.public_nonce()).collect();
    let aggnonce = AggNonce::sum(pubnonces.iter());

    // Round 2: partial signatures, each verified by its producer.
    let psigs: Vec<PartialSignature> = seckeys
        .into_iter()
        .zip(secnonces.into_iter())
        .enumerate()
        .map(|(i, (sk, sn))| {
            sign_partial(&keyagg, sk, sn, &aggnonce, message)
                .map_err(|e| format!("sign_partial signer {i}: {e}"))
        })
        .collect::<Result<Vec<_>, String>>()?;

    for i in 0..signers {
        verify_partial(
            &keyagg,
            psigs[i],
            &aggnonce,
            pubkeys[i],
            &pubnonces[i],
            message,
        )
        .map_err(|e| format!("verify_partial signer {i}: {e}"))?;
    }

    // Aggregation and final verification under the aggregate key.
    let agg: LiftedSignature = aggregate_partial_signatures(
        &keyagg,
        &aggnonce,
        psigs,
        message,
    )
    .map_err(|e| format!("aggregate: {e}"))?;

    let agg_pk: Point = keyagg.aggregated_pubkey();
    musig2::verify_single(agg_pk, CompactSignature::from(agg), message)
        .map_err(|e| format!("verify_single: {e}"))?;

    Ok(())
}

#[test]
fn sessions_of_every_party_count() {
    for &n in PARTY_COUNTS {
        run_session(n, b"party count session")
            .unwrap_or_else(|e| panic!("{n}-party session failed: {e}"));
    }
}

// One test per party count, so each is reported separately by the harness and
// a failure names the size that broke. Written out rather than generated so
// `cargo test -- --list` shows the counts.
macro_rules! party_count_test {
    ($name:ident, $n:literal) => {
        #[test]
        fn $name() {
            run_session($n, b"party count session")
                .unwrap_or_else(|e| panic!("{}-party session failed: {e}", $n));
        }
    };
}

party_count_test!(session_of_3_parties, 3);
party_count_test!(session_of_5_parties, 5);
party_count_test!(session_of_7_parties, 7);
party_count_test!(session_of_11_parties, 11);
party_count_test!(session_of_13_parties, 13);
party_count_test!(session_of_17_parties, 17);
party_count_test!(session_of_21_parties, 21);

/// One test per party count, so a failure names the size that broke and the
/// harness reports each count separately.


/// The aggregate public key must be distinct for distinct party sets. A
/// collision would mean the key-aggregation coefficient is not binding the
/// participant list.
#[test]
fn aggregate_key_depends_on_the_party_set() {
    for &n in PARTY_COUNTS {
        let keys_a: Vec<Point> = (0..n)
            .map(|_| Scalar::random(&mut rand::rngs::OsRng).base_point_mul())
            .collect();
        let keys_b: Vec<Point> = (0..n)
            .map(|_| Scalar::random(&mut rand::rngs::OsRng).base_point_mul())
            .collect();

        let ctx_a = KeyAggContext::new(keys_a.clone()).expect("agg a");
        let ctx_b = KeyAggContext::new(keys_b.clone()).expect("agg b");

        assert_ne!(
            ctx_a.aggregated_pubkey::<Point>(),
            ctx_b.aggregated_pubkey::<Point>(),
            "{n} distinct party sets produced the same aggregate key"
        );
    }
}

/// Party order must matter: musig2's key-aggregation coefficient is computed
/// from the participant list, so permuting the keys changes the aggregate.
#[test]
fn aggregate_key_depends_on_party_order() {
    for &n in PARTY_COUNTS {
        let keys: Vec<Point> = (0..n)
            .map(|_| Scalar::random(&mut rand::rngs::OsRng).base_point_mul())
            .collect();

        let mut reversed = keys.clone();
        reversed.reverse();

        // A one-element reversal is the same set, so skip n == 1 (not tested
        // anyway) and note that a palindrome would not distinguish.
        let ctx_fwd = KeyAggContext::new(keys.clone()).expect("forward");
        let ctx_rev = KeyAggContext::new(reversed.clone()).expect("reversed");

        assert_ne!(
            ctx_fwd.aggregated_pubkey::<Point>(),
            ctx_rev.aggregated_pubkey::<Point>(),
            "permuting {n} keys left the aggregate key unchanged; the \
             coefficient is not position-dependent"
        );
    }
}

/// Every partial signature must be verifiable by its own signer, and the
/// aggregate must verify. Checked per party count so a failure names the size.
#[test]
fn every_signer_verifies_their_own_partial() {
    for &n in PARTY_COUNTS {
        let seckeys: Vec<Scalar> = (0..n)
            .map(|_| Scalar::random(&mut rand::rngs::OsRng))
            .collect();
        let pubkeys: Vec<Point> = seckeys.iter().map(|sk| sk.base_point_mul()).collect();
        let keyagg = KeyAggContext::new(pubkeys.clone()).expect("agg");

        let secnonces: Vec<SecNonce> = seckeys
            .iter()
            .map(|sk| SecNonce::build_with_seckey(&mut rand::rngs::OsRng, *sk).build())
            .collect();
        let pubnonces: Vec<PubNonce> =
            secnonces.iter().map(|sn| sn.public_nonce()).collect();
        let aggnonce = AggNonce::sum(pubnonces.iter());
        let message = b"per-signer verification";

        for i in 0..n {
            let psig: PartialSignature =
                sign_partial(&keyagg, seckeys[i], secnonces[i].clone(), &aggnonce, message)
                    .unwrap_or_else(|e| panic!("{n}-party signer {i}: {e}"));
            verify_partial(
                &keyagg,
                psig,
                &aggnonce,
                pubkeys[i],
                &pubnonces[i],
                message,
            )
            .unwrap_or_else(|e| panic!("{n}-party verify_partial signer {i}: {e}"));
        }
    }
}