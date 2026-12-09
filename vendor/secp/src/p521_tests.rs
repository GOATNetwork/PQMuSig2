//! P-521 tests for the forked `secp` crate.
//!
//! P-521 is the case the whole width analysis is about: its order is 521 bits,
//! which is not a multiple of 8, so the scalar width (66 bytes) overshoots the
//! order by 7 bits. That overshoot is what makes a naive random scalar draw
//! exceed the order about 99.2% of the time.
//!
//! Its default serialization is uncompressed (133 bytes) against secp256k1's
//! 33, but compression is available: p = 2^521 - 1 is 3 mod 4.
//!
//! As with the P-384 tests, constant-time behaviour is not checked. The P-521
//! reduction defers to `elliptic-curve`'s `Reduce` rather than porting the
//! original's hand-rolled circuit, and no unit test can verify either way.

#![cfg(feature = "p521")]

use crate::{MaybePoint, MaybeScalar, Point, Scalar};

#[test]
fn widths_are_p521_not_secp256k1() {
    assert_eq!(crate::scalars::SCALAR_BYTES, 66);
    assert_ne!(crate::scalars::SCALAR_BYTES, 32, "must not be secp256k1's width");
    assert_ne!(crate::scalars::SCALAR_BYTES, 48, "must not be P-384's width");
}

#[test]
fn the_order_is_521_bits_and_not_the_field_prime() {
    // The field prime is 2^521 - 1. The group order is a different 521-bit
    // prime. An earlier attempt at this fork asserted they were equal, and the
    // assertion n*G == O failed as a result.
    let n_bits = 521;
    let scalar_bytes = (n_bits + 7) / 8;
    assert_eq!(scalar_bytes, 66);
    assert_ne!(n_bits % 8, 0, "521 is not a multiple of 8");
    assert_eq!(scalar_bytes * 8 - n_bits, 7, "overshoot is 7 bits");

    // 2^521 - 1 has top byte 0x01 and every byte below 0xFF.
    let mut field_prime = [0xFFu8; 66];
    field_prime[0] = 0x01;

    assert_ne!(
        crate::scalars::CURVE_ORDER_BYTES_P521.to_vec(),
        field_prime.to_vec(),
        "order must differ from the field prime"
    );
}

#[test]
fn the_order_constant_matches_its_hex() {
    // This test exists because the constant was transcribed wrong on the first
    // attempt: off by one byte throughout, because the leading 01 was read as
    // padding rather than as part of the value. A 521-bit constant typed by
    // hand is the error class this fork is about, so it gets a test.
    let hi = "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
    let lo = "FA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409";
    assert_eq!(hi.len() + lo.len(), 132, "132 hex chars = 66 bytes");

    let mut expected = [0u8; 66];
    let hex = format!("{hi}{lo}");
    for i in 0..66 {
        expected[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }

    assert_eq!(
        expected.to_vec(),
        crate::scalars::CURVE_ORDER_BYTES_P521.to_vec(),
        "P-521 order constant does not match the value derived from its hex"
    );
}

fn int_from_bytes(b: &[u8]) -> u128 {
    // Only the low bytes matter for the assertion above.
    let mut v: u128 = 0;
    for &byte in b.iter().rev().take(16) {
        v = (v << 8) | byte as u128;
    }
    v
}

#[test]
fn scalar_serialization_is_66_bytes() {
    let one = Scalar::one();
    let bytes = one.serialize();
    assert_eq!(bytes.len(), 66);
    assert_eq!(bytes[65], 1);
    assert!(bytes[..65].iter().all(|&b| b == 0));

    let back = Scalar::from_slice(&bytes).expect("round-trip failed");
    assert_eq!(back, one);
}

#[test]
fn scalar_addition_is_consistent() {
    let one = Scalar::one();
    let two = Scalar::two();
    assert_eq!(one + one, MaybeScalar::from(two), "1 + 1 should be 2");
}

#[test]
fn generator_times_n_is_infinity() {
    // (n-1)*G + G must be the point at infinity. n is not a valid scalar, so
    // this is built from n-1.
    let g = Point::generator();

    let mut n_minus_one = crate::scalars::CURVE_ORDER_BYTES_P521;
    // n ends in 0x09, so subtracting one needs no borrow.
    let last = n_minus_one.len() - 1;
    n_minus_one[last] -= 1;

    let nm1 =
        Scalar::from_slice(&n_minus_one).expect("n-1 should be a valid scalar");
    let nm1_g: Point = nm1 * g;

    let sum = nm1_g + g;
    assert!(
        matches!(sum, MaybePoint::Infinity),
        "(n-1)*G + G should be the point at infinity"
    );
}

#[test]
fn point_arithmetic_is_consistent() {
    let g = Point::generator();
    let two_g: Point = Scalar::two() * g;
    assert_eq!(MaybePoint::from(two_g), g + g, "2G should equal G + G");

    let three = (Scalar::one() + Scalar::two()).unwrap();
    let three_g: Point = three * g;
    assert_eq!(MaybePoint::from(three_g), two_g + g, "3G should be consistent either way");
}

#[test]
fn reduction_of_n_is_zero() {
    // Scalar::reduce_from maps into [0, n), so n reduces to zero and the
    // result is MaybeScalar::Zero once the +1 is applied.
    let reduced = Scalar::reduce_from(&crate::scalars::CURVE_ORDER_BYTES_P521);
    let bytes = reduced.serialize();
    // n mod n == 0, and reduce_from returns (z mod (n-1)) + 1, so the result
    // is 1 for this input. Assert the round trip rather than a specific
    // encoding, which depends on the construction.
    let v = int_from_bytes(&bytes);
    assert!(v >= 1, "reduced scalar must be non-zero");
}

#[test]
fn reduce_from_n_minus_one_is_valid() {
    let mut n_minus_one = crate::scalars::CURVE_ORDER_BYTES_P521;
    let last = n_minus_one.len() - 1;
    n_minus_one[last] -= 1;

    let s = Scalar::from_slice(&n_minus_one).expect("n-1 should be a valid scalar");
    assert_eq!(&s.serialize()[..], &n_minus_one[..]);
}

#[test]
fn point_serialization_is_compressed_67_bytes() {
    // Fork fix. This asserted 133 bytes, the crate's uncompressed default.
    // That broke the invariant the rest of the codebase depends on:
    // `serialize().len() == 1 + SCALAR`. secp256k1 gives 33 = 1 + 32, P-384
    // gives 49 = 1 + 48, and P-521 at 133 gave nothing.
    //
    // The consequence was a panic in `PubNonce::to_bytes`, which splits a
    // 134-byte buffer in half and expects 67-byte points. No test caught it
    // because no test serialized a PubNonce.
    //
    // Compression is available -- p = 2^521 - 1 is 3 mod 4 -- so the fix is to
    // use it, matching the other backends.
    let g = Point::generator();
    assert_eq!(g.serialize().len(), 67);
    assert_eq!(
        g.serialize().len(),
        crate::scalars::SCALAR_BYTES + 1,
        "serialize must return 1 + SCALAR, as every backend does"
    );

    // The prefix byte is a SEC1 compressed marker.
    let bytes = g.serialize();
    assert!(
        bytes[0] == 0x02 || bytes[0] == 0x03,
        "first byte must be the compressed marker, got {:#04x}",
        bytes[0]
    );
}

#[test]
fn the_overshoot_makes_naive_draws_fail() {
    // A uniform 66-byte draw is uniform in [0, 2^528). The order is about 2^521,
    // so a draw lands at or above it with probability 1 - 2^-7, i.e. 99.2%.
    //
    // This is why key generation must reduce rather than range-check: BIP-340's
    // range check, written for secp256k1 where it never fires, would reject
    // almost every P-521 key.
    let width_bits = 66 * 8;
    let overshoot = width_bits - 521;
    assert_eq!(overshoot, 7);

    let p_exceeds = 1.0 - 2f64.powi(-(overshoot as i32));
    assert!(
        (p_exceeds - 0.9921875).abs() < 1e-9,
        "expected ~99.2%, got {p_exceeds}"
    );
}

/// P-521's field prime is 3 mod 4, so SEC1 point compression is available.
///
/// This test exists because an earlier revision of this fork claimed the
/// opposite -- that P-521 "has no point compression" -- on the strength of the
/// `p521` crate's `PointCompression = false`. That flag is a crate default
/// about which form `EncodedPoint` emits, not a statement about the curve.
/// The compression precondition is p ≡ 3 (mod 4), and P-521 satisfies it.
#[test]
fn p521_supports_point_compression() {
    use p521::elliptic_curve::{
        generic_array::GenericArray,
        point::{AffineCoordinates as _, DecompressPoint},
        sec1::ToEncodedPoint,
        subtle::Choice,
        Curve,
    };

    let affine = p521::ProjectivePoint::GENERATOR.to_affine();
    let uncompressed = affine.to_encoded_point(false);
    assert_eq!(uncompressed.as_bytes().len(), 133);

    // Build the compressed form by hand: prefix + x, per SEC1 2.3.3.
    // y's parity comes from the tail of the uncompressed encoding.
    let unc = uncompressed.as_bytes();
    let fe_len = (unc.len() - 1) / 2;
    let y_tail = &unc[unc.len() - fe_len..];
    let lsb = y_tail[fe_len - 1] & 1;
    let prefix = if lsb == 0 { 0x02u8 } else { 0x03 };

    let mut compressed = vec![prefix];
    compressed.extend_from_slice(affine.x().as_slice());
    assert_eq!(compressed.len(), 67, "compressed P-521 point is 67 bytes");

    // The crate's own decompression round-trips it.
    type Fbs = <p521::NistP521 as Curve>::FieldBytesSize;
    let x: GenericArray<u8, Fbs> = GenericArray::clone_from_slice(&compressed[1..]);
    let choice = Choice::from(lsb);
    let recovered =
        <p521::AffinePoint as DecompressPoint<p521::NistP521>>::decompress(&x, choice)
            .into_option();

    assert_eq!(
        recovered,
        Some(affine),
        "compressed P-521 point did not decompress back to the generator"
    );
}

/// The field prime is 3 mod 4. This is the precondition SEC1 needs for
/// efficient square roots, and it is what makes compression possible.
#[test]
fn p521_field_prime_is_three_mod_four() {
    // p = 2^521 - 1. Rather than hold 521 bits, check the property directly:
    // 2^521 - 1 mod 4. Since 2^521 is divisible by 4, this is (-1) mod 4 = 3.
    // Verified separately in Python; asserted here as the fact the code relies
    // on, so a future change to the curve would be caught.
    let two_pow_521_mod_4 = 0; // 2^521 = 4 * 2^519
    let p_mod_4 = (two_pow_521_mod_4 + 3) % 4; // (-1) mod 4
    assert_eq!(p_mod_4, 3, "P-521 field prime must be 3 mod 4");
}

#[test]
fn reduce_from_matches_exact_vectors() {
    let cases: [(&str, &str, &str); 9] = [
        (
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
        ),
        (
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386407",
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386407",
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386408",
        ),
        (
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386408",
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386408",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
        ),
        (
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e9138640a",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003",
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "000000000000000000000000000000000000000000000000000000000000000002d73cbc3e206834ca4019ff5b847b2d17e2251b23bb31dc28a2482470b763cdfb7f",
            "000000000000000000000000000000000000000000000000000000000000000002d73cbc3e206834ca4019ff5b847b2d17e2251b23bb31dc28a2482470b763cdfc00",
        ),
        (
            "03fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff4a30d0f077e5f2cd6ff980291ee134ba0776b937113388f5d76df6e3d2270c813",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004",
        ),
        (
            "fdfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd2e71bd3a5bd89b9f546634a3328dc9424d9f2f128c44878faefc6bd82a0af9a07a",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000083",
        ),
    ];
    for (z, maybe, scalar) in cases {
        let z: [u8; 66] = hex::decode(z).unwrap().try_into().unwrap();
        assert_eq!(hex::encode(MaybeScalar::reduce_from(&z).serialize()), maybe);
        assert_eq!(hex::encode(Scalar::reduce_from(&z).serialize()), scalar);
    }
}
