//! Does the hash abstraction pick a hasher that actually covers the backend's
//! order, and does it reject one that does not?
//!
//! The objective requires hash support across curves. This test checks the
//! selection rule against the *active* backend rather than a hard-coded order
//! bit count, so it stays true when the feature changes:
//!
//!   * the selected hasher covers `widths::order_bits()` at `widths::HASH`
//!   * a digest narrower than the order is rejected by `sufficient_for`
//!   * on a backend whose order exceeds 256 bits, SHA-256 is not selected
//!
//! Run with: cargo test --no-default-features --features <backend>,rand --test hash_selection

use musig2::hash::{Hasher, Sha256Hasher, Shake256Hasher, hasher_for_order};
use musig2::widths;

#[test]
fn selected_hasher_covers_the_active_backend() {
    let order_bits = widths::order_bits();
    let h = hasher_for_order(order_bits);
    let width = widths::HASH;

    assert!(
        h.sufficient_for(order_bits, width),
        "the selected hasher cannot cover a {}-bit order at {} bytes",
        order_bits,
        width
    );
    assert_eq!(
        width,
        Shake256Hasher::width_for_order(order_bits),
        "widths::HASH must equal the derived width for the order"
    );
}

#[test]
fn the_selected_hasher_produces_full_width_digests() {
    // Not just the width rule: the digest actually comes back at the requested
    // size, for a message longer than one block.
    let order_bits = widths::order_bits();
    let h = hasher_for_order(order_bits);
    let msg = vec![0xA5u8; 200];
    let d = h.tagged_digest(b"MuSig/nonce", &msg, widths::HASH);
    assert_eq!(d.len(), widths::HASH);
}

#[test]
fn a_narrow_digest_is_rejected() {
    // The PuTTY failure mode, stated as a property: 32 bytes cannot feed a
    // 384- or 521-bit order. This must be false for every wide backend.
    let order_bits = widths::order_bits();
    if order_bits > 256 {
        assert!(
            !Sha256Hasher.sufficient_for(order_bits, 32),
            "SHA-256 at 32 bytes must not cover a {}-bit order",
            order_bits
        );
    }
    // And the wide hasher covers it at the derived width.
    assert!(Shake256Hasher.sufficient_for(order_bits, widths::HASH));
}

#[cfg(feature = "p521")]
#[test]
fn p521_does_not_select_sha256() {
    let order_bits = widths::order_bits();
    let h = hasher_for_order(order_bits);
    assert_eq!(
        h.fixed_width(),
        None,
        "P-521 must select the variable-width hasher, not fixed-width SHA-256"
    );
    assert_eq!(order_bits, 521);
    assert_eq!(widths::HASH, 66);
}

/// Fork fix. This asserted P-384 selects the *variable-width* hasher. That was
/// true when `hasher_for_order` had two branches. SHA-384 is the FIPS-approved
/// pairing for P-384 and is fixed-width at 48 bytes, so the assertion is
/// inverted: what matters is that SHA-256 is not selected, not that the
/// selection is variable-width.
#[cfg(feature = "p384")]
#[test]
fn p384_does_not_select_sha256() {
    let order_bits = widths::order_bits();
    let h = hasher_for_order(order_bits);
    assert_ne!(
        h.fixed_width(),
        Some(32),
        "P-384 must not select SHA-256: 32 bytes cannot cover 384 bits"
    );
    assert_eq!(order_bits, 384);
    assert_eq!(widths::HASH, 48);
    assert!(h.sufficient_for(order_bits, widths::HASH));
}

#[cfg(any(feature = "secp256k1", feature = "k256"))]
#[test]
fn secp256k1_selects_sha256_and_stays_byte_compatible() {
    let h = hasher_for_order(256);
    assert_eq!(h.fixed_width(), Some(32));

    // The tagged digest must match the BIP-340 construction exactly, or the
    // secp256k1 path is not byte-identical to BIP-327/BIP-340.
    let expected = {
        use sha2::{Digest, Sha256};
        let tag = b"MuSig/nonce";
        let th = Sha256::digest(tag);
        let mut s = Sha256::new();
        s.update(th);
        s.update(th);
        s.update(b"hello");
        s.finalize().to_vec()
    };
    let got = h.tagged_digest(b"MuSig/nonce", b"hello", 32);
    assert_eq!(got, expected, "secp256k1 tagged hash must stay BIP-340 identical");
}
/// Verify the claim made in ADVERSARIAL.md defect 1: the key-aggregation
/// coefficient hash is wide even though the list hash is not.
///
/// If `widths::HASH` ever became narrower than the order, the coefficient
/// itself would suffer the PuTTY failure mode and this test would catch it.
#[test]
fn the_coefficient_hash_is_not_narrower_than_the_order() {
    let order_bits = widths::order_bits();
    assert!(
        widths::HASH * 8 >= order_bits,
        "widths::HASH ({} bytes = {} bits) is narrower than the {}-bit order; \
         the key-aggregation coefficient would be drawn from a range that \
         does not cover the modulus",
        widths::HASH,
        widths::HASH * 8,
        order_bits
    );
}
