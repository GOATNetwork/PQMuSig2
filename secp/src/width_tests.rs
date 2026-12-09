//! Encoding tests that run on every backend.
//!
//! Every width here comes from the backend constants, so the same assertions
//! check secp256k1, P-384 and P-521. The fixed-vector suites elsewhere in the
//! crate cover secp256k1 only.

use crate::{
    MaybePoint, MaybeScalar, Point, Scalar, COMPRESSED_POINT_BYTES, SCALAR_BYTES,
    UNCOMPRESSED_POINT_BYTES,
};

fn sample_scalar() -> Scalar {
    MaybeScalar::from(0x5eed_c0ff_ee00_1234_5678_9abc_def0_1357_u128)
        .not_zero()
        .unwrap()
}

fn sample_point() -> Point {
    sample_scalar().base_point_mul()
}

#[test]
fn point_widths_match_the_backend_encodings() {
    let point = sample_point();
    assert_eq!(point.serialize().len(), COMPRESSED_POINT_BYTES);
    assert_eq!(
        point.serialize_uncompressed().len(),
        UNCOMPRESSED_POINT_BYTES
    );
    assert_eq!(COMPRESSED_POINT_BYTES, 1 + SCALAR_BYTES);
    assert_eq!(UNCOMPRESSED_POINT_BYTES, 1 + 2 * SCALAR_BYTES);
}

#[test]
fn scalar_hex_round_trips() {
    let scalar = sample_scalar();
    for hex in [format!("{:x}", scalar), format!("{:X}", scalar)] {
        assert_eq!(hex.len(), 2 * SCALAR_BYTES);
        assert_eq!(hex.parse::<Scalar>().unwrap(), scalar);
        assert_eq!(
            hex.parse::<MaybeScalar>().unwrap(),
            MaybeScalar::Valid(scalar)
        );
    }
    assert_eq!(
        format!("{:x}", MaybeScalar::Valid(scalar)),
        format!("{:x}", scalar)
    );
}

#[test]
fn zero_scalar_round_trips() {
    let zero = MaybeScalar::Zero;
    for hex in [format!("{:x}", zero), format!("{:X}", zero)] {
        assert_eq!(hex, "0".repeat(2 * SCALAR_BYTES));
        assert_eq!(hex.parse::<MaybeScalar>().unwrap(), zero);
        assert!(hex.parse::<Scalar>().is_err());
    }

    let bytes = zero.serialize();
    assert_eq!(MaybeScalar::from_slice(&bytes).unwrap(), zero);
    assert_eq!(MaybeScalar::try_from(bytes).unwrap(), zero);
    assert!(Scalar::try_from(bytes).is_err());
}

#[test]
fn scalar_arrays_have_the_backend_width() {
    let scalar = sample_scalar();
    let bytes: [u8; SCALAR_BYTES] = scalar.serialize();
    assert_eq!(Scalar::try_from(bytes).unwrap(), scalar);
    assert_eq!(Scalar::try_from(&bytes).unwrap(), scalar);
    assert_eq!(
        MaybeScalar::try_from(bytes).unwrap(),
        MaybeScalar::Valid(scalar)
    );
    assert_eq!(
        MaybeScalar::try_from(&bytes).unwrap(),
        MaybeScalar::Valid(scalar)
    );
    assert_eq!(<[u8; SCALAR_BYTES]>::from(scalar), bytes);
    assert_eq!(
        <[u8; SCALAR_BYTES]>::from(MaybeScalar::Valid(scalar)),
        bytes
    );
    assert_eq!(
        <[u8; SCALAR_BYTES]>::from(MaybeScalar::Zero),
        [0; SCALAR_BYTES]
    );
}

#[test]
fn point_hex_round_trips() {
    let point = sample_point();

    let compressed = [
        format!("{:x}", point),
        format!("{:X}", point),
        point.to_string(),
    ];
    for hex in compressed {
        assert_eq!(hex.len(), 2 * COMPRESSED_POINT_BYTES);
        assert_eq!(hex.parse::<Point>().unwrap(), point);
        assert_eq!(hex.parse::<MaybePoint>().unwrap(), MaybePoint::Valid(point));
    }

    for hex in [format!("{:+x}", point), format!("{:+X}", point)] {
        assert_eq!(hex.len(), 2 * UNCOMPRESSED_POINT_BYTES);
        assert_eq!(hex.parse::<Point>().unwrap(), point);
        assert_eq!(hex.parse::<MaybePoint>().unwrap(), MaybePoint::Valid(point));
    }

    assert_eq!(format!("{:?}", point), format!("Point({:x})", point));
    assert_eq!(MaybePoint::Valid(point).to_string(), point.to_string());
    assert_eq!(
        format!("{:+x}", MaybePoint::Valid(point)),
        format!("{:+x}", point)
    );
}

#[test]
fn infinity_round_trips() {
    let inf = MaybePoint::Infinity;
    assert_eq!(format!("{:x}", inf), "0".repeat(2 * COMPRESSED_POINT_BYTES));
    assert_eq!(
        format!("{:+x}", inf),
        "0".repeat(2 * UNCOMPRESSED_POINT_BYTES)
    );

    for hex in [
        format!("{:x}", inf),
        format!("{:X}", inf),
        format!("{:+x}", inf),
        inf.to_string(),
    ] {
        assert_eq!(hex.parse::<MaybePoint>().unwrap(), inf);
        assert!(hex.parse::<Point>().is_err());
    }

    let compressed = inf.serialize();
    let uncompressed = inf.serialize_uncompressed();
    assert_eq!(MaybePoint::from_slice(&compressed).unwrap(), inf);
    assert_eq!(MaybePoint::from_slice(&uncompressed).unwrap(), inf);
    assert_eq!(MaybePoint::try_from(compressed).unwrap(), inf);
    assert_eq!(MaybePoint::try_from(uncompressed).unwrap(), inf);
    assert!(Point::from_slice(&compressed).is_err());
    assert!(Point::from_slice(&uncompressed).is_err());
}

#[test]
fn point_arrays_have_the_backend_width() {
    let point = sample_point();
    let compressed: [u8; COMPRESSED_POINT_BYTES] = point.serialize();
    let uncompressed: [u8; UNCOMPRESSED_POINT_BYTES] = point.serialize_uncompressed();

    assert_eq!(Point::try_from(compressed).unwrap(), point);
    assert_eq!(Point::try_from(&compressed).unwrap(), point);
    assert_eq!(Point::try_from(uncompressed).unwrap(), point);
    assert_eq!(Point::try_from(&uncompressed).unwrap(), point);
    assert_eq!(
        MaybePoint::try_from(compressed).unwrap(),
        MaybePoint::Valid(point)
    );
    assert_eq!(
        MaybePoint::try_from(&uncompressed).unwrap(),
        MaybePoint::Valid(point)
    );

    assert_eq!(<[u8; COMPRESSED_POINT_BYTES]>::from(point), compressed);
    assert_eq!(<[u8; UNCOMPRESSED_POINT_BYTES]>::from(point), uncompressed);
    assert_eq!(
        <[u8; COMPRESSED_POINT_BYTES]>::from(MaybePoint::Infinity),
        [0; COMPRESSED_POINT_BYTES]
    );
    assert_eq!(
        <[u8; UNCOMPRESSED_POINT_BYTES]>::from(MaybePoint::Infinity),
        [0; UNCOMPRESSED_POINT_BYTES]
    );
}

#[cfg(any(feature = "k256", feature = "p384", feature = "p521"))]
#[test]
fn encoded_point_round_trips() {
    #[cfg(any(feature = "p384", feature = "p521"))]
    use crate::k256;

    let point = sample_point();
    let encoded = k256::EncodedPoint::from(point);
    assert_eq!(encoded.as_bytes(), &point.serialize_uncompressed()[..]);
    assert_eq!(Point::try_from(encoded).unwrap(), point);
    assert_eq!(
        MaybePoint::try_from(k256::EncodedPoint::from(MaybePoint::Valid(point))).unwrap(),
        MaybePoint::Valid(point)
    );

    let inf = k256::EncodedPoint::from(MaybePoint::Infinity);
    assert!(inf.is_identity());
    assert_eq!(MaybePoint::try_from(inf).unwrap(), MaybePoint::Infinity);
}

#[cfg(feature = "serde")]
#[test]
fn serde_round_trips() {
    let scalar = sample_scalar();
    let json = serde_json::to_string(&scalar).unwrap();
    assert_eq!(json, format!("\"{:x}\"", scalar));
    assert_eq!(serde_json::from_str::<Scalar>(&json).unwrap(), scalar);
    assert_eq!(
        serde_json::from_str::<MaybeScalar>(&json).unwrap(),
        MaybeScalar::Valid(scalar)
    );

    let zero = serde_json::to_string(&MaybeScalar::Zero).unwrap();
    assert_eq!(zero, format!("\"{}\"", "0".repeat(2 * SCALAR_BYTES)));
    assert_eq!(
        serde_json::from_str::<MaybeScalar>(&zero).unwrap(),
        MaybeScalar::Zero
    );
    assert!(serde_json::from_str::<Scalar>(&zero).is_err());

    let point = sample_point();
    let json = serde_json::to_string(&point).unwrap();
    assert_eq!(json, format!("\"{:x}\"", point));
    assert_eq!(serde_json::from_str::<Point>(&json).unwrap(), point);
    assert_eq!(
        serde_json::from_str::<MaybePoint>(&json).unwrap(),
        MaybePoint::Valid(point)
    );
    let uncompressed = format!("\"{:+x}\"", point);
    assert_eq!(serde_json::from_str::<Point>(&uncompressed).unwrap(), point);

    let inf = serde_json::to_string(&MaybePoint::Infinity).unwrap();
    assert_eq!(
        inf,
        format!("\"{}\"", "0".repeat(2 * COMPRESSED_POINT_BYTES))
    );
    assert_eq!(
        serde_json::from_str::<MaybePoint>(&inf).unwrap(),
        MaybePoint::Infinity
    );
    assert!(serde_json::from_str::<Point>(&inf).is_err());
}
