//! Verify that the four defect fixes actually changed behaviour.
//!
//! A fix that changes nothing is unfalsifiable. These tests pin the new
//! behaviour so a regression back to the old code fails.

use musig2::hash::{Hasher, Sha256Hasher, Sha384Hasher, Sha512Hasher, Shake256Hasher, hasher_for_order};
use musig2::widths;

/// Fix 3: selection now has SHA-384 and SHA-512 branches.
#[test]
fn selection_covers_the_approved_pairs() {
    assert_eq!(hasher_for_order(256).fixed_width(), Some(32), "P-256 -> SHA-256");
    assert_eq!(hasher_for_order(384).fixed_width(), Some(48), "P-384 -> SHA-384");
    assert_eq!(hasher_for_order(521).fixed_width(), None, "P-521 -> SHAKE256");

    // SHA-512 must never be picked for 521 bits: it would leave the top 9
    // bits unreachable, which is CVE-2024-31497.
    assert!(!Sha512Hasher.sufficient_for(521, 64));
}

/// The three fixed-width hashers must each refuse an over-wide request rather
/// than truncating silently.
#[test]
fn fixed_width_hashers_refuse_over_wide_requests() {
    let msg = b"x";
    let r = std::panic::catch_unwind(|| Sha256Hasher.tagged_digest(b"t", msg, 33));
    assert!(r.is_err(), "SHA-256 must refuse 33 bytes");

    let r = std::panic::catch_unwind(|| Sha384Hasher.tagged_digest(b"t", msg, 49));
    assert!(r.is_err(), "SHA-384 must refuse 49 bytes");

    let r = std::panic::catch_unwind(|| Sha512Hasher.tagged_digest(b"t", msg, 65));
    assert!(r.is_err(), "SHA-512 must refuse 65 bytes");
}

/// The selected hasher for the active backend covers the order at the derived
/// width. Fix 1 depends on this: `hash_pubkeys` now uses `widths::HASH`.
#[test]
fn the_active_backend_selection_covers_its_order() {
    let order_bits = widths::order_bits();
    let h = hasher_for_order(order_bits);
    assert!(
        h.sufficient_for(order_bits, widths::HASH),
        "backend selection cannot cover a {}-bit order at {} bytes",
        order_bits,
        widths::HASH
    );
}

/// SHAKE256 remains available for orders no fixed hash reaches.
#[test]
fn shake256_is_still_reachable_for_very_wide_orders() {
    let h = hasher_for_order(1024);
    assert_eq!(h.fixed_width(), None, "1024 bits has no fixed-output hash");
    assert!(h.sufficient_for(1024, 128));
}
