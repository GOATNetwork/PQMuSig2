//! Report the widths and hash sufficiency for every curve in scope.
//!
//! This is the mechanical half of the retargeting question: which of the
//! original crate's hardcoded literals dissolve when the curve is generic, and
//! what each curve would need instead.

use pqmusig2_analysis::{TaggedHash, Widths};

fn main() {
    println!("\n{}", "=".repeat(78));
    println!("MuSig2 wire widths: derived vs the original crate's literals");
    println!("{}", "=".repeat(78));

    // The literals in musig2 0.1.1, for comparison.
    println!("\nOriginal musig2 0.1.1 hardcodes:");
    println!("  SEC_NONCE_SIZE         = 64");
    println!("  PUB_NONCE_SIZE         = 66");
    println!("  PARTIAL_SIGNATURE_SIZE = 32");
    println!("  SCHNORR_SIGNATURE_SIZE = 64");
    println!("  point serialization    = [u8; 33]");
    println!("  curve order            = [u8; 32] literal");

    // P-521 has no RustCrypto crate with this trait surface, so its widths are
    // stated rather than derived. Everything else is derived from the curve.
    let p521 = Widths {
        scalar: 66, point: 67, sec_nonce: 132, pub_nonce: 134,
        partial_signature: 66, signature: 132, order_bits: 521,
    };
    let curves: Vec<(&str, Widths, bool)> = vec![
        ("secp256k1", Widths::of::<k256::Secp256k1>(256), false),
        ("P-256", Widths::of::<p256::NistP256>(256), false),
        ("P-384", Widths::of::<p384::NistP384>(384), false),
        ("P-521", p521, true),
    ];

    println!("\n{}", "-".repeat(78));
    println!("{:<12} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>9}",
             "curve", "n bits", "scalar", "point", "secN", "pubN", "psig", "sig");
    println!("{}", "-".repeat(78));
    for (name, w, derived) in &curves {
        let _ = derived;
        println!("{:<12} {:>8} {:>8} {:>8} {:>8} {:>8} {:>8} {:>9}",
                 name, w.order_bits, w.scalar, w.point,
                 w.sec_nonce, w.pub_nonce, w.partial_signature, w.signature);
    }
    println!("\nP-521 widths are stated, not derived: no RustCrypto crate exposes");
    println!("secp521r1 with the elliptic-curve trait surface.");

    println!("\n{}", "=".repeat(78));
    println!("Hash sufficiency: can SHA-256 feed this curve's modulus?");
    println!("{}", "=".repeat(78));
    println!("\n{:<12} {:>8} {:>10} {:>10} {:>12}",
             "curve", "n bits", "SHA-256", "SHAKE256", "bits unreachable");
    println!("{}", "-".repeat(78));
    for (name, w, _) in &curves {
        let sha_ok = w.hash_sufficient_for(TaggedHash::Sha256);
        let shake_ok = w.hash_sufficient_for(TaggedHash::Shake256);
        let unreachable = w.order_bits.saturating_sub(256);
        println!("{:<12} {:>8} {:>10} {:>10} {:>12}",
                 name, w.order_bits,
                 if sha_ok { "ok" } else { "TOO NARROW" },
                 if shake_ok { "ok" } else { "too narrow" },
                 if unreachable > 0 { format!("{} bits", unreachable) } else { "0".to_string() });
    }

    println!("\n{}", "=".repeat(78));
    println!("Scalar draw exceedance: the unaligned-order problem");
    println!("{}", "=".repeat(78));
    println!("\nA random scalar-width draw is uniform in [0, 2^width). When the");
    println!("width overshoots the order, most draws land at or above it.");
    println!("\n{:<12} {:>8} {:>8} {:>8} {:>14}",
             "curve", "n bits", "width", "slack", "P(draw >= n)");
    println!("{}", "-".repeat(78));
    for (name, w, _) in &curves {
        let slack = w.scalar as i64 * 8 - w.order_bits as i64;
        println!("{:<12} {:>8} {:>8} {:>8} {:>14.6}",
                 name, w.order_bits, w.scalar * 8, slack, w.p_draw_exceeds_order());
    }

    println!("\n{}", "=".repeat(78));
    println!("What dissolves and what does not");
    println!("{}", "=".repeat(78));
    println!("\nDissolves once the curve is a type parameter:");
    println!("  - wire widths (derived from the order and point encoding)");
    println!("  - point serialization (CompressedPointSize accounts for P-521)");
    println!("  - the curve order itself (Curve::ORDER, not a literal)");
    println!("\nDoes not dissolve:");
    println!("  - the hash output width. SHA-256 gives 32 bytes; a 384- or");
    println!("    521-bit order needs more. Switching to SHAKE256 changes");
    println!("    every hash in the protocol, so the result is a new scheme,");
    println!("    not a retargeted one.");
    println!("  - the scalar draw procedure. On an unaligned order a random");
    println!("    draw exceeds the order ~99% of the time, so key generation");
    println!("    must reduce rather than range-check.");
    println!();
}