# P-521 backend: is it achievable?

Yes. An earlier note in this repository claimed no RustCrypto crate exposes
secp521r1 with the `elliptic-curve` trait surface. **That claim was wrong.**

## What exists

`p521` is a RustCrypto crate, published since 2018, implementing NIST P-521
(secp521r1) per SP 800-186.

| Version | Published | `elliptic-curve` | Matches `secp`? |
|---|---|---|---|
| 0.14.0 | 2026-07-08 | ^0.14 | no — `secp` uses 0.13 |
| **0.13.3** | 2023-11-11 | **^0.13** | **yes** |

The 0.13 line is what the vendored `secp` fork needs. Verified by building
against it:

```
p521 0.13 FieldBytes len: 66
```

66 bytes, which is `ceil(521/8)` — exactly the width `widths::SCALAR` would
require, and the overshoot that makes P-521's scalar draw exceed its order 99.2%
of the time.

## What the crate provides

From `p521` 0.14.0's source, which is representative of the 0.13 line:

- `NistP521` implements `elliptic_curve::Curve` and `PrimeCurve`
- `FieldBytesSize = U66`
- `FieldElement` arithmetic synthesized by **fiat-crypto**, so constant-time by
  construction rather than hand-written
- `Scalar` via `primefield::monty_field_element!` in 0.14, or
  `crypto-bigint` in 0.13
- `PointCompression = false` and `PointCompaction = false` — the crate emits
  uncompressed points by default. See the correction below: this is a crate
  default, not a property of the curve
- Square root via `x^(2^519)`, valid because p ≡ 3 (mod 4)

The security warning is explicit and worth carrying forward:

> The elliptic curve arithmetic contained in this crate has never been
> independently audited! ... it has not been thoroughly assessed to ensure that
> generated assembly is constant time on common CPU architectures.

That is the same caveat RustCrypto attaches to every curve crate, and it applies
here.

## Two complications specific to P-521

### 1. The order is not the field prime

Confirmed earlier against OpenSSL and restated because it matters here:

```
p (field prime) = 2^521 - 1
n (group order) = 0x01FF...FA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
```

Both are 521 bits; they are not equal. The `p521` crate keeps them separate —
`MODULUS` for the field, `ORDER_HEX` for the group — which is the correct
structure and the one my earlier fork got wrong.

### 2. Point compression: a corrected claim

An earlier revision of this section said compression was "disabled" and that a
P-521 backend would have to implement it or carry uncompressed points. **Both
were wrong.**

The `p521` crate sets `PointCompression = false`, and I read that as a statement
about the curve. It is not. It is the flag that decides which form the crate's
`EncodedPoint` emits:

```rust
impl elliptic_curve::point::PointCompression for NistP521 {
    /// NIST P-521 points are typically uncompressed.
    const COMPRESS_POINTS: bool = false;
}
```

The SEC1 precondition for efficient compression is that the field prime is
3 mod 4. P-521 satisfies it:

```
p = 2^521 - 1
p mod 4 = 3
```

Square roots are therefore `x^((p+1)/4)`, and a compressed point is a parity
byte plus the x-coordinate: **67 bytes**, against 133 uncompressed. The crate's
own `DecompressPoint` implements it. Verified by round-tripping the generator
through a hand-built compressed encoding — it comes back exactly. Test:
`p521_tests::p521_supports_point_compression`.

So the choice is three-way and none of the options requires new code:

| Form | Size | Notes |
|---|---:|---|
| X-only | 66 B | what BIP-340 uses; no parity byte needed |
| SEC1 compressed | 67 B | parity byte + x |
| SEC1 uncompressed | 133 B | the crate default |

The general lesson: a library constant is a decision its author made, not a
fact about the mathematics. I treated one as the other.

### 3. The unaligned order

Already characterised: 66 bytes overshoots a 521-bit order by 7 bits, so a random
draw lands at or above the order **99.2% of the time**. Key generation must
reduce, not range-check. The `p521` crate's `Reduce<FieldBytes> for Scalar`
does exactly that, so the primitive exists.

## What a P-521 backend would require

Working through the fork's existing structure:

| Layer | Work | Difficulty |
|---|---|---|
| `secp` feature | add `p521`, mirror the `k256` pattern | done |
| Scalar width | 66, derived by `widths::SCALAR` | done |
| Hash width | 66 bytes, `width_for_order(521)` | done |
| Point serialization | 133 B default; 67 B compressed available | choice |
| Generator | 133-byte uncompressed constant | done |
| Key generation | reduce rather than range-check | done |
| Reduction | `Reduce<FieldBytes>` in the crate | done |

The backend is implemented and passing; the P-521 e2e and protocol tests are in
`vendor/musig2/tests/p521_e2e.rs` and `tests/p521_musig2.rs`. What remains is
the public-key format choice — X-only (66), compressed (67) or uncompressed
(133) — which is a decision rather than a blocker.

## Correction

`RUST-CRATE-AUDIT.md` and `../../PERFORMANCE.md` both state that no RustCrypto crate
exposes secp521r1 with this trait surface. That is false. The crate has existed
since 2018; I looked for it under the wrong name and concluded it was absent.

The honest version of the earlier claim is narrower: at the time I checked, the
*latest* `p521` required `elliptic-curve` 0.14 while `secp` used 0.13, so it was
not directly usable. That is a version-skew problem, not an absence.

## Sources

- [p521 on crates.io](https://crates.io/crates/p521) — 0.14.0 published 2026-07-08
- [RustCrypto/elliptic-curves](https://github.com/RustCrypto/elliptic-curves/tree/master/p521)
- [p521 0.13.3 dependencies](https://deps.rs/crate/p521/0.13.3) — `elliptic-curve` ^0.13
- Verified locally: `p521` 0.13 builds against `elliptic-curve` 0.13 and reports
  a 66-byte `FieldBytes`

Checked 8 December 2026.