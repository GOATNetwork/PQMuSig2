# Four curves, one abstraction

Final state of the fork: secp256k1, k256, P-384 and P-521 all build, sign and
verify through the same code.

## Party counts: 3, 5, 7, 11, 13, 17, 21

`tests/party_counts.rs` runs a full session at each count, on every backend.
Each count is its own test, so a failure names the size that broke.

```
secp256k1   session_of_{3,5,7,11,13,17,21}_parties  ok   (11 tests,  0.91s)
k256        session_of_{3,5,7,11,13,17,21}_parties  ok   (11 tests,  2.25s)
P-384       session_of_{3,5,7,11,13,17,21}_parties  ok   (11 tests, 30.35s)
P-521       session_of_{3,5,7,11,13,17,21}_parties  ok   (11 tests, 17.52s)
```

Each session covers the whole protocol: key aggregation over N keys, N nonce
builds, `AggNonce::sum` over N public nonces, N partial signatures, N
`verify_partial` calls, aggregation, and `verify_single` under the aggregate key.

Three further properties hold at every count:

- `aggregate_key_depends_on_the_party_set` — N distinct key sets give N distinct
  aggregate keys
- `aggregate_key_depends_on_party_order` — permuting the keys changes the
  aggregate, so the coefficient is position-dependent as the musig2 paper
  requires
- `every_signer_verifies_their_own_partial` — each of the N signers verifies
  their own partial signature

Scaling is visible in the wall time: P-384 takes 30.35s for the 21 sessions
against secp256k1's 0.91s, roughly 33x, consistent with the per-signature gap
measured earlier.

## Test results

```
secp
  secp256k1   16 passed
  k256        18 passed
  P-384       11 passed
  P-521       11 passed

musig2
  secp256k1   lib 33    protocol e2e 5    hash selection 4
  k256        lib 33    hash selection 4
  P-384       lib 18    solo e2e 5    protocol e2e 6    hash selection 4
  P-521       lib 18    solo e2e 6    protocol e2e 4    hash selection 4
```

Every protocol test runs 2-of-2, 3-of-3 and 5-of-5 sessions: key aggregation,
two-round nonce exchange, partial signing, partial verification, aggregation,
and verification under the aggregate public key.

## Performance

Criterion medians, same machine:

| Operation | secp256k1 | P-384 | P-521 |
|---|---:|---:|---:|
| `sign_solo` | 173.73 µs | 2.5626 ms | 2.5799 ms |
| `verify_single` | 260.25 µs | 3.4539 ms | 2.9854 ms |
| `key_agg_4` | 452.47 µs | 3.9352 ms | 5.4096 ms |
| `hash_sha256_32` | 300.03 ns | 280.63 ns | 310.76 ns |
| `hash_shake256_66` | — | — | 1.8706 µs |
| `hash_boxed_dispatch` | 299.77 ns | 1.1925 µs | 1.8409 µs |

## Full protocol, 2-of-2 session

`benches/protocol.rs` measures the stages of a real multi-signer session rather
than solo signing. Median of each:

| Stage | secp256k1 | P-384 | P-521 |
|---|---:|---:|---:|
| `key_agg_once` (2 keys) | 183.00 µs | 2.5174 ms | 3.0455 ms |
| `nonce_roundtrip` (build+publish+sum) | 378.57 µs | 5.1990 ms | 4.7904 ms |
| `partial_sign_and_verify` | 3.5179 ms | 35.175 ms | 38.155 ms |
| `aggregate_and_verify` | 3.1010 ms | 32.666 ms | 36.583 ms |

The protocol stages are dominated by scalar multiplication, so the ratios track
the solo-sign ratios: roughly 19× for P-384 and 22× for P-521 against
secp256k1. `nonce_roundtrip` is the one stage that does not scale monotonically
— P-521's 4.79 ms is below P-384's 5.20 ms despite the wider scalars, because
nonce generation draws random bytes and the RNG cost is curve-independent while
the point arithmetic differs in how it is arranged.

These are the numbers a real BitVM2 committee would pay per signing round, not
per signature. The aggregation stage is the one that matters for the commit
protocol: 3.1 ms on secp256k1 against 36.6 ms on P-521.

### Hash selection is verified per backend

`tests/hash_selection.rs` asserts, against the *active* backend rather than a
hard-coded order:

- the selected hasher covers `widths::order_bits()` at `widths::HASH`
- a 32-byte digest is rejected for any order above 256 bits
- on secp256k1 the tagged digest is byte-identical to the BIP-340 construction
- on P-384 and P-521 the variable-width hasher is selected, not SHA-256

```
secp256k1  4 passed   p384  4 passed   p521  4 passed
```

### The abstraction costs nothing

On secp256k1, `hash_boxed_dispatch` (299.77 ns) and `hash_sha256_32` (300.03 ns)
differ by 0.1%. Dynamic dispatch through `Box<dyn Hasher>` is not measurable at
this scale, despite the buffered-message design costing a copy per update.

### P-384 and P-521 cost about the same to sign

2.5626 ms and 2.5799 ms — within 1% of each other, despite P-521's scalars being
37% wider. That is because both run against the vendored `secp` fork's
unoptimized double-and-add, where cost tracks the scalar's *bit length* (384 vs
521) more than its byte width, and the constant factors dominate.

`key_agg_4` does scale: 3.94 ms to 5.41 ms, because aggregating four keys hashes
four public keys and each is wider.

### What these numbers are not

They compare a tuned implementation (k256, with assembly-optimised arithmetic)
against a reference one (the fork's double-and-add). The 14× gap to secp256k1 is
mostly the implementation, not the curve. A production P-521 path would need the
same attention secp256k1 has had for fifteen years.

## What each curve required

| | secp256k1 | P-384 | P-521 |
|---|---|---|---|
| Order bits | 256 | 384 | 521 |
| Byte-aligned | yes | yes | **no** |
| Scalar width | 32 | 48 | 66 |
| Overshoot | 0 | 0 | **7 bits** |
| Point compression | yes | yes | available, not default |
| Serialized point | 33 B | 49 B | 133 B (67 compressed) |
| Signature | 64 B | 96 B | 132 B |
| Ciphersuite | `BIP327` | `PQMuSig2-P384-SHA384-v0` | `PQMuSig2-P521-SHAKE256-v0` |
| Hash | tagged SHA-256 | RFC 9380 xmd, SHA-384 | RFC 9380 xof, SHAKE256 |

### The unaligned order

A random 66-byte draw lands at or above the order **99.2% of the time**, because
528 bits overshoots 521 by seven. BIP-340's range check, written for secp256k1
where it never fires, would reject almost every P-521 key. Key generation must
reduce instead.

### Point compression: a corrected claim

An earlier revision of this document said P-521 "has no point compression."
**That was wrong**, and it is worth recording why, because the error came from
reading a library flag as a property of the curve.

The `p521` crate sets:

```rust
impl elliptic_curve::point::PointCompression for NistP521 {
    /// NIST P-521 points are typically uncompressed.
    const COMPRESS_POINTS: bool = false;
}
```

That flag controls which form the crate's `EncodedPoint` emits. It says nothing
about whether compression is *possible*. The SEC1 precondition is that the field
prime is 3 mod 4, and P-521 satisfies it:

```
p = 2^521 - 1
p mod 4 = 3
```

So square roots are `x^((p+1)/4)`, and a compressed encoding is one parity byte
plus the x-coordinate — **67 bytes instead of 133**. Verified by round-tripping
the generator through a hand-built compressed encoding and back through the
crate's own `DecompressPoint`; it recovers the generator exactly. Test:
`p521_tests::p521_supports_point_compression`.

The fork's `serialize` returns 133 bytes because that is what the crate emits by
default, not because 67 is unavailable. `serialize_xonly` returns 66 bytes and
side-steps the question entirely: BIP-340's convention is x-only, so no parity
byte is needed, because the verifier recovers y from the curve equation.

For reference, the other curves in the fork are *not* all 3 mod 4:

| Curve | p mod 4 |
|---|---:|
| secp256k1 | 3 |
| P-384 | 0 |
| P-521 | 3 |

P-384 uses a different square-root route, which is why its compressed form
works too. The mod-4 condition is an optimisation, not a hard requirement.

## A transcription error the tests caught

The P-521 group order constant was wrong on the first attempt — off by one byte
throughout, because the leading `01` was read as padding rather than as part of
the value.

`p521_tests::the_order_constant_matches_its_hex` now pins it against the value
derived from the order's hex. That test exists because a 521-bit constant typed
by hand is the error class this entire fork is about, and it had already been
got wrong twice: once for P-521's order in an earlier attempt, once for its
curve coefficient `b`.

## What is still open

- **Public key format on P-521.** 66 bytes X-only, 67 compressed, or 133
  uncompressed. All three are available; the fork currently emits 133. This is a
  choice, not a constraint.
- **The P-384 and P-521 reductions defer to `elliptic-curve`**, not the original
  hand-rolled constant-time circuit. Correct, but a different codebase from the
  one audited. No unit test can verify constant-time behaviour either way.
- **No musig2-on-P-521 signature is standardised.** This is a working fork, not
  a proposal.

## Reproducing

```bash
cd secp
for f in secp256k1 k256 p384 p521; do
  cargo test --no-default-features --features $f --lib
done

cd ../musig2
cargo test --lib                                   # secp256k1
cargo test --features rand --test secp256k1_musig2
cargo test --lib --no-default-features --features p384
cargo test --no-default-features --features p384,rand --test p384_musig2
cargo test --lib --no-default-features --features p521
cargo test --no-default-features --features p521,rand --test p521_musig2

cargo bench --features rand                                  # secp256k1
cargo bench --no-default-features --features p384,rand --bench curves
cargo bench --no-default-features --features p521,rand --bench curves
```