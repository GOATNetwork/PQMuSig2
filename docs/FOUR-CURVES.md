# Four curves, one abstraction

Final state of the fork: secp256k1, k256, P-384 and P-521 all build, sign and
verify through the same code.

## Party counts: 3, 5, 7, 11, 13, 17, 21

`tests/party_counts.rs` runs a full session at each count, on every backend.
Each count is its own test, so a failure names the size that broke.

```
secp256k1   session_of_{3,5,7,11,13,17,21}_parties  ok   (11 tests,  0.38s)
k256        session_of_{3,5,7,11,13,17,21}_parties  ok   (11 tests,  1.65s)
P-384       session_of_{3,5,7,11,13,17,21}_parties  ok   (11 tests, 27.20s)
P-521       session_of_{3,5,7,11,13,17,21}_parties  ok   (11 tests, 14.68s)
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

Scaling is visible in the wall time: P-384 takes 27.20s for the suite against
secp256k1's 0.38s, roughly 70x. These are `cargo test` times, an unoptimised
build, so they do not match the release benchmarks below: P-521 is much faster
than P-384 here, and close to it there.

## Test results

```
secp
  secp256k1   18 passed
  k256        20 passed
  P-384       14 passed
  P-521       16 passed

musig2
  secp256k1   lib 50    protocol e2e 5    BIP-327 vectors 6    doc 24
  k256        lib 50    protocol e2e 5    BIP-327 vectors 5    doc 24
  P-384       lib 24    solo e2e 5    protocol e2e 6    suite vectors 6
  P-521       lib 24    solo e2e 6    protocol e2e 4    suite vectors 6

  every backend: hash selection 5, fix verification 4, wire round-trip 5,
                 party counts 11
```

Every protocol test runs 2-of-2, 3-of-3 and 5-of-5 sessions: key aggregation,
two-round nonce exchange, partial signing, partial verification, aggregation,
and verification under the aggregate public key.

## Performance

Criterion medians after the fixes in `PERFORMANCE.md`, one pinned core of a
shared Xeon Platinum 8375C, rustc 1.100, 2026-12-09. secp256k1 runs on two
backends: libsecp256k1 (the default) and k256. Signers hold a `Keypair`, so
the public key is derived once. The machine was shared; repeated runs moved by
up to 20%.

| Operation | libsecp256k1 | k256 | P-384 | P-521 |
|---|---:|---:|---:|---:|
| `sign_solo` | 36.840 µs | 75.271 µs | 848.32 µs | 964.51 µs |
| `verify_single` | 83.626 µs | 169.60 µs | 2.0096 ms | 2.0522 ms |
| `key_agg_4` | 132.99 µs | 303.95 µs | 3.6394 ms | 3.8974 ms |
| `hash_sha256_32` | 231.78 ns | 236.30 ns | 232.62 ns | 230.00 ns |
| `hash_shake256_66` | 1.1762 µs | 1.1993 µs | 1.2383 µs | 1.1526 µs |
| `hash_boxed_dispatch` | 233.31 ns | 240.12 ns | 477.97 ns | 1.0926 µs |

`hash_boxed_dispatch` runs whichever hasher `hasher_for_order` picks: SHA-256
on secp256k1, SHA-384 on P-384, SHAKE256 on P-521. The three hash rows measure
the `hash` module, which the protocol no longer calls. It hashes through
`ciphersuite::TaggedHash` instead (`docs/CIPHERSUITES.md`), so the protocol
rows below include the suites' RFC 9380 hashes.

## Full protocol, 2-of-2 session

`benches/protocol.rs` measures the stages of a real multi-signer session rather
than solo signing. Median of each:

| Stage | libsecp256k1 | k256 | P-384 | P-521 |
|---|---:|---:|---:|---:|
| `key_agg_once` (2 keys) | 50.847 µs | 155.47 µs | 2.4008 ms | 2.1604 ms |
| `nonce_roundtrip` (build+publish+sum) | 134.69 µs | 323.80 µs | 3.6323 ms | 4.2656 ms |
| `partial_sign_and_verify` | 998.88 µs | 2.0566 ms | 28.523 ms | 27.381 ms |
| `aggregate_and_verify` | 866.13 µs | 2.2796 ms | 23.875 ms | 23.241 ms |

Each stage includes the ones before it: `partial_sign_and_verify` builds the
nonces again, and `aggregate_and_verify` is a whole session, from nonces to a
verified signature.

The protocol stages are dominated by scalar multiplication, so the ratios track
the solo-sign ratios: 10–15× for P-384 and 10–14× for P-521 against k256.
P-384 and P-521 are within noise of each other: P-521 is 10% faster to
aggregate keys here and 17% slower to build nonces.

These are the numbers a real BitVM2 committee would pay per signing round, not
per signature. The aggregation stage is the one that matters for the commit
protocol: 0.87 ms on libsecp256k1 (2.3 ms on k256) against 23.2 ms on P-521.

### Hash selection is verified per backend

`tests/hash_selection.rs` asserts, against the *active* backend rather than a
hard-coded order:

- the selected hasher covers `widths::order_bits()` at `widths::HASH`
- a 32-byte digest is rejected for any order above 256 bits
- on secp256k1 the tagged digest is byte-identical to the BIP-340 construction
- on P-384 and P-521 the variable-width hasher is selected, not SHA-256
- the key-aggregation coefficient hash is not narrower than the order

```
secp256k1  5 passed   k256  5 passed   p384  5 passed   p521  5 passed
```

### The abstraction costs nothing

On secp256k1, `hash_boxed_dispatch` (233.31 ns) and `hash_sha256_32` (231.78 ns)
differ by 0.7%. Dynamic dispatch through `Box<dyn Hasher>` is not measurable at this scale, despite the
buffered-message design costing a copy per update.

### P-521 costs little more than P-384

Signing takes 848 µs on P-384 and 965 µs on P-521, 14% apart; verification
takes 2.01 ms and 2.05 ms. P-521's scalars are 37% wider. Both backends multiply
through RustCrypto's `p384` and `p521` crates, so the closeness is those
crates' arithmetic. This run does not profile why.

`key_agg_4` grows 7%, from 3.64 ms to 3.90 ms: aggregating four keys hashes
four public keys, and each is wider.

### What these numbers are not

They are not the curves' floor. k256 is the like-for-like baseline, since all
three are RustCrypto curves, and P-384 and P-521 cost 10–15× more than it. Part
of that is the curves: a wider field makes every field multiplication dearer,
and a longer scalar takes more of them. Part is how much tuning each crate has
had. These runs do not separate the two.

Neither secp256k1 backend is fully tuned either. k256 is built without its
`precomputed-tables` feature, so its `k·G` has no generator table. After the
fixes in `PERFORMANCE.md`, a 2-of-2 session on libsecp256k1 makes 12 fixed-base
and 11 variable-base multiplications. Part of that is BIP-327's recommended
self-check: `sign_partial` recomputes the signer's public nonce and verifies
its own partial signature before returning it. `verify_single` still computes
`s·G` and `e·P` separately rather than in one joint multiplication.

On P-384, field inversion is about a fifth of `sign_solo` and a third of
`verify_single`: about 3 inversions per signature, 11 per verification and 99
per 2-of-2 session, at roughly 57 µs each. The fork stores points in affine
form, so every multiplication or addition ends in an inversion; where all 11
per verification come from is not traced.

## What each curve required

| | secp256k1 | P-384 | P-521 |
|---|---|---|---|
| Order bits | 256 | 384 | 521 |
| Byte-aligned | yes | yes | **no** |
| Scalar width | 32 | 48 | 66 |
| Overshoot | 0 | 0 | **7 bits** |
| Point compression | yes | yes | yes; the `p521` crate's default is not |
| Serialized point | 33 B | 49 B | 67 B (133 uncompressed) |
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

The fork's `serialize` returns the 67-byte compressed form, not the crate's
133-byte default (defect 6 in `ADVERSARIAL.md`). `serialize_xonly` returns 66
bytes and side-steps the question entirely: BIP-340's convention is x-only, so
no parity byte is needed, because the verifier recovers y from the curve
equation.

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

cargo bench --features rand                                  # libsecp256k1
for f in k256 p384 p521; do
  cargo bench --no-default-features --features $f,rand       # curves and protocol
done
```