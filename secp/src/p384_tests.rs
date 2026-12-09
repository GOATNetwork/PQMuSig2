//! P-384 tests for the forked `secp` crate.
//!
//! The crate's own test modules are written against secp256k1: they assume
//! 32-byte scalars, reference `CURVE_ORDER_BYTES` and `MAX_U256` directly, and
//! use operators only implemented for that backend. Patching all of that would
//! mean rewriting the suite rather than testing the port.
//!
//! So this is a separate module checking the things that matter about a curve
//! port:
//!
//!   1. The generator has the claimed order.
//!   2. Scalars round-trip through serialization at the P-384 width.
//!   3. Reduction modulo the order is correct, including at and above n.
//!   4. Point arithmetic is consistent.
//!   5. The width constants are P-384's, not secp256k1's.
//!
//! It does NOT check constant-time behaviour. The P-384 reduction defers to
//! `elliptic-curve`'s `Reduce` rather than porting the original's hand-rolled
//! circuit, so the constant-time property comes from a different codebase than
//! the one under audit. That trade is deliberate and recorded in the fork
//! notes; no unit test can verify it either way.

#![cfg(feature = "p384")]

use crate::{MaybePoint, MaybeScalar, Point, Scalar};

/// The P-384 group order, 48-byte big-endian.
///
/// n = 2^384 - 2^128 - 2^96 + 2^32 - 1, per FIPS 186-4 / SEC2.
const P384_ORDER: [u8; 48] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF, 0x58, 0x1A, 0x0D, 0xB2,
    0x48, 0xB0, 0xA7, 0x7A, 0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73,
];

#[test]
fn widths_are_p384_not_secp256k1() {
    // The whole point of the fork: these must NOT be the secp256k1 values.
    assert_eq!(crate::scalars::SCALAR_BYTES, 48);
    assert_ne!(crate::scalars::SCALAR_BYTES, 32, "must not be secp256k1's width");
}

#[test]
fn scalar_serialization_round_trips_at_48_bytes() {
    let one = Scalar::one();
    let bytes = one.serialize();
    assert_eq!(bytes.len(), 48);

    // Serialization of 1 is 47 zero bytes followed by 0x01.
    assert_eq!(bytes[47], 1);
    assert!(bytes[..47].iter().all(|&b| b == 0));

    let back = Scalar::from_slice(&bytes).expect("round-trip failed");
    assert_eq!(back, one);
}

#[test]
fn scalar_addition_is_consistent() {
    let one = Scalar::one();
    let two = Scalar::two();
    let sum = one + one;
    assert_eq!(sum, MaybeScalar::from(two), "1 + 1 should be 2");
}

#[test]
fn generator_times_n_is_infinity() {
    // n*G must be the point at infinity. This confirms the generator, the
    // arithmetic and the order all agree.
    //
    // Built as (n-1)*G + G rather than n*G directly, since n is not a valid
    // scalar (scalars live in [1, n)).
    let g = Point::generator();

    let mut n_minus_one = P384_ORDER;
    // n ends in 0x73, so subtracting one needs no borrow.
    let last = n_minus_one.len() - 1;
    n_minus_one[last] -= 1;

    let nm1 = Scalar::from_slice(&n_minus_one).expect("n-1 should be a valid scalar");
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

    let two = Scalar::two();
    let two_g: Point = two * g;
    assert_eq!(MaybePoint::from(two_g), g + g, "2G should equal G + G");

    let three = (Scalar::one() + Scalar::two()).unwrap();
    let three_g: Point = three * g;
    assert_eq!(MaybePoint::from(three_g), two_g + g, "3G should be consistent either way");
}

#[test]
fn reduction_of_n_is_zero() {
    // n reduced mod n is 0. reduce_from maps into [0, n), so this must be Zero.
    let reduced = MaybeScalar::reduce_from(&P384_ORDER);
    assert!(
        matches!(reduced, MaybeScalar::Zero),
        "n reduced mod n should be Zero"
    );
}

#[test]
fn reduction_is_identity_below_the_order() {
    // A value well below n passes through unchanged.
    let mut bytes = [0u8; 48];
    bytes[47] = 42;
    let s = MaybeScalar::reduce_from(&bytes);
    let expected = Scalar::from_slice(&bytes).expect("42 should be a valid scalar");
    assert_eq!(s, MaybeScalar::from(expected));
}

#[test]
fn reduce_from_n_minus_one_is_valid() {
    // n-1 is the largest valid scalar.
    let mut n_minus_one = P384_ORDER;
    let last = n_minus_one.len() - 1;
    n_minus_one[last] -= 1;

    let s = Scalar::from_slice(&n_minus_one).expect("n-1 should be a valid scalar");
    let bytes = s.serialize();
    assert_eq!(&bytes[..], &n_minus_one[..]);
}

#[test]
fn serialize_xonly_is_48_bytes() {
    let g = Point::generator();
    let x = g.serialize_xonly();
    assert_eq!(x.len(), 48, "P-384 x coordinate is 48 bytes");
}

#[test]
fn lift_x_round_trips_the_generator() {
    let g = Point::generator();
    let x = g.serialize_xonly();
    let lifted = Point::lift_x(&x).expect("generator x should lift");
    // lift_x uses the even-y convention, so compare x coordinates rather than
    // full points: the generator's y may be odd.
    assert_eq!(lifted.serialize_xonly(), x);
}

#[test]
fn maybe_point_serialization_is_48_bytes() {
    let g = Point::generator();
    let x = MaybePoint::from(g).serialize_xonly();
    assert_eq!(x.len(), 48);

    let inf_x = MaybePoint::Infinity.serialize_xonly();
    assert_eq!(inf_x.len(), 48);
    assert!(inf_x.iter().all(|&b| b == 0), "infinity serializes to zeros");
}
// ---------------------------------------------------------------------------
// P-521 order constant
// ---------------------------------------------------------------------------

/// The P-521 group order, pinned against the value computed from its hex.
///
/// This test exists because the constant was transcribed wrong on the first
/// attempt -- off by one byte throughout, because the hex was read as 66 bytes
/// of payload when the leading `01` is part of the value. A 521-bit constant
/// typed by hand is the error class this whole fork is about, so it gets a test
/// rather than a comment.
#[cfg(feature = "p521")]
#[test]
fn p521_order_constant_is_correct() {
    // n = 2^521 - 1 is the FIELD prime. The group order is a different prime.
    let field_prime = (2u64 << 515).wrapping_sub(1); // not used; see below
    let _ = field_prime;

    // The order, reconstructed from its two 66-character halves.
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

/// The order must be 521 bits, and must differ from the field prime.
#[cfg(feature = "p521")]
#[test]
fn p521_order_is_521_bits_and_not_the_field_prime() {
    let n_bits = 521;
    let scalar_bytes = (n_bits + 7) / 8;
    assert_eq!(scalar_bytes, 66);
    assert_ne!(n_bits % 8, 0, "521 is not a multiple of 8");
    assert_eq!(scalar_bytes * 8 - n_bits, 7, "overshoot is 7 bits");

    // The field prime is 2^521 - 1: its top byte is 0x01 and every byte below
    // is 0xFF. The order shares the top byte but differs in the body.
    let mut field_prime = [0xFFu8; 66];
    field_prime[0] = 0x01;

    assert_ne!(
        crate::scalars::CURVE_ORDER_BYTES_P521.to_vec(),
        field_prime.to_vec(),
        "order must differ from the field prime"
    );
}

#[test]
fn reduce_from_matches_exact_vectors() {
    let cases: [(&str, &str, &str); 8] = [
        (
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52971",
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52971",
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972",
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972",
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002",
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52974",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003",
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "000000000000000000000000000000000000000000000000389cb27e0bc8d220a7e5f24db74f58851313e695333ad68c",
            "000000000000000000000000000000000000000000000000389cb27e0bc8d220a7e5f24db74f58851313e695333ad68e",
        ),
        (
            "000000000000000000000000000000000000000000000000389cb27e0bc8d220a7e5f24db74f58851313e695333ad68c",
            "000000000000000000000000000000000000000000000000389cb27e0bc8d220a7e5f24db74f58851313e695333ad68c",
            "000000000000000000000000000000000000000000000000389cb27e0bc8d220a7e5f24db74f58851313e695333ad68d",
        ),
    ];
    for (z, maybe, scalar) in cases {
        let z: [u8; 48] = hex::decode(z).unwrap().try_into().unwrap();
        assert_eq!(hex::encode(MaybeScalar::reduce_from(&z).serialize()), maybe);
        assert_eq!(hex::encode(Scalar::reduce_from(&z).serialize()), scalar);
    }
}
