//! Serialization round-trips for every wire type, on every backend.
//!
//! This test exists because a fifth defect was found only by accident: a
//! scratch program that printed a nonce panicked inside `PubNonce::to_bytes`,
//! because `PUB_NONCE_SIZE` assumed a compressed point (67 bytes on P-521)
//! while `Point::serialize` returned the crate's uncompressed default (133).
//!
//! No existing test caught it, because no test serialized a `PubNonce`. The
//! protocol itself never needed to -- `PubNonce` is passed by value within a
//! process -- so the encode/decode path was simply unexercised.
//!
//! Every fixed-length wire type now gets a round-trip check, so a width
//! mismatch anywhere fails loudly rather than at first use.

use musig2::secp::{Point, Scalar};
use musig2::{BinaryEncoding, PubNonce, SecNonce};

/// A public nonce must survive encode then decode, on any backend.
#[test]
fn pubnonce_round_trips() {
    let secnonce = SecNonce::build_with_pubkey(&mut rand::rngs::OsRng, Point::generator()).build();
    let pubnonce = secnonce.public_nonce();

    let bytes = pubnonce.to_bytes();
    assert_eq!(
        bytes.len(),
        musig2::PUB_NONCE_SIZE,
        "serialized length must equal PUB_NONCE_SIZE"
    );

    let decoded = PubNonce::from_bytes(&bytes).expect("PubNonce decode failed");
    assert_eq!(
        decoded.to_bytes().to_vec(),
        bytes.to_vec(),
        "PubNonce did not survive a round trip"
    );
}

/// A secret nonce must survive encode then decode.
#[test]
fn secnonce_round_trips() {
    let secnonce = SecNonce::build_with_pubkey(&mut rand::rngs::OsRng, Point::generator()).build();

    let bytes = secnonce.to_bytes();
    assert_eq!(bytes.len(), musig2::SEC_NONCE_SIZE);

    let decoded = SecNonce::from_bytes(&bytes).expect("SecNonce decode failed");
    assert_eq!(decoded.to_bytes().to_vec(), bytes.to_vec());
}

/// A point must serialize to exactly `1 + SCALAR` bytes.
///
/// This is the invariant whose violation caused the fifth defect. secp256k1
/// gives 33 = 1 + 32, P-384 gives 49 = 1 + 48, and P-521 gave 133 until it was
/// switched to the compressed form.
#[test]
fn point_serializes_to_one_plus_scalar() {
    let g = Point::generator();
    let bytes = g.serialize();
    assert_eq!(
        bytes.len(),
        musig2::widths::SCALAR + 1,
        "Point::serialize must return 1 + SCALAR bytes"
    );

    // And the first byte is a SEC1 compressed marker.
    assert!(
        bytes[0] == 0x02 || bytes[0] == 0x03,
        "first byte must be the compressed marker, got {:#04x}",
        bytes[0]
    );
}

/// An x-only public key must serialize to exactly `SCALAR` bytes.
#[test]
fn xonly_serializes_to_scalar() {
    let seckey = Scalar::random(&mut rand::rngs::OsRng);
    let point: Point = seckey.base_point_mul();
    assert_eq!(point.serialize_xonly().len(), musig2::widths::SCALAR);
}

/// A scalar must serialize to exactly `SCALAR` bytes.
#[test]
fn scalar_serializes_to_scalar() {
    let s = Scalar::random(&mut rand::rngs::OsRng);
    assert_eq!(s.serialize().len(), musig2::widths::SCALAR);
}