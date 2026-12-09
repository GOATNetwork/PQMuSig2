# Four curves, one abstraction

Final state of the fork: secp256k1, k256, P-384 and P-521 all build, sign and
verify through the same code.

## Party counts: 3, 5, 7, 11, 13, 17, 21

`tests/party_counts.rs` runs a full session at each count, on every backend.
Each count is its own test, so a failure names the size that broke.

```
secp256k1   session_of_{3,5,7,11,13,17,21}_parties  ok   (11 tests,  1.24s)
k256        session_of_{3,5,7,11,13,17,21}_parties  ok   (11 tests,  2.58s)
P-384       session_of_{3,5,7,11,13,17,21}_parties  ok   (11 tests, 36.94s)
P-521       session_of_{3,5,7,11,13,17,21}_parties  ok   (11 tests, 23.28s)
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

Scaling is visible in the wall time: P-384 takes 36.94s for the suite against
secp256k1's 1.24s, roughly 30x. These are `cargo test` times, an unoptimised
build, so they do not match the release benchmarks below: P-521 is faster than
P-384 here and slightly slower there.

## Test results

```
secp
  secp256k1   16 passed
  k256        18 passed
  P-384       12 passed
  P-521       14 passed

musig2
  secp256k1   lib 45    protocol e2e 5    BIP-327 vectors 6    doc 24
  k256        lib 45    protocol e2e 5    BIP-327 vectors 5    doc 24
  P-384       lib 20    solo e2e 5    protocol e2e 6    suite vectors 6
  P-521       lib 20    solo e2e 6    protocol e2e 4    suite vectors 6

  every backend: hash selection 5, fix verification 4, wire round-trip 5,
                 party counts 11
```

Every protocol test runs 2-of-2, 3-of-3 and 5-of-5 sessions: key aggregation,
two-round nonce exchange, partial signing, partial verification, aggregation,
and verification under the aggregate public key.

## Performance

Criterion medians on main after the ciphersuites (9798e82), one pinned core of
a shared Xeon Platinum 8375C, rustc 1.100, 2026-12-09. secp256k1 runs on two
backends: libsecp256k1 (the default) and k256. The libsecp256k1 column was
measured after the context fix in `PERFORMANCE.md`; the fix touches no other
backend.

| Operation | libsecp256k1 | k256 | P-384 | P-521 |
|---|---:|---:|---:|---:|
| `sign_solo` | 67.178 µs | 153.24 µs | 1.7326 ms | 1.9683 ms |
| `verify_single` | 92.942 µs | 161.25 µs | 2.2163 ms | 2.2162 ms |
| `key_agg_4` | 138.77 µs | 300.27 µs | 3.9985 ms | 4.4150 ms |
| `hash_sha256_32` | 245.08 ns | 232.37 ns | 246.16 ns | 233.54 ns |
| `hash_shake256_66` | 1.1903 µs | 1.1241 µs | 1.1541 µs | 1.2176 µs |
| `hash_boxed_dispatch` | 237.07 ns | 255.40 ns | 539.00 ns | 1.2747 µs |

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
| `key_agg_once` (2 keys) | 57.172 µs | 166.56 µs | 1.9756 ms | 2.0730 ms |
| `nonce_roundtrip` (build+publish+sum) | 182.93 µs | 515.25 µs | 5.1534 ms | 6.2878 ms |
| `partial_sign_and_verify` | 1.2143 ms | 2.3915 ms | 30.011 ms | 31.439 ms |
| `aggregate_and_verify` | 1.0641 ms | 2.0602 ms | 24.617 ms | 27.122 ms |

Each stage includes the ones before it: `partial_sign_and_verify` builds the
nonces again, and `aggregate_and_verify` is a whole session, from nonces to a
verified signature.

The protocol stages are dominated by scalar multiplication, so the ratios track
the solo-sign ratios: 10–13× for P-384 and 12–13× for P-521 against k256.
Every stage costs more on P-521 than on P-384, by 5–22%.

These are the numbers a real BitVM2 committee would pay per signing round, not
per signature. The aggregation stage is the one that matters for the commit
protocol: 1.1 ms on libsecp256k1 (2.1 ms on k256) against 27.1 ms on P-521.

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

On secp256k1, `hash_boxed_dispatch` (237.07 ns) and `hash_sha256_32` (245.08 ns)
differ by 3%, and the dispatched one is the faster: noise. Dynamic dispatch
through `Box<dyn Hasher>` is not measurable at this scale, despite the
buffered-message design costing a copy per update.

### P-521 costs little more than P-384

Signing takes 1.73 ms on P-384 and 1.97 ms on P-521, 14% apart; verification
takes 2.22 ms on both. P-521's scalars are 37% wider. Both backends multiply
through RustCrypto's `p384` and `p521` crates, so the closeness is those
crates' arithmetic. This run does not profile why.

`key_agg_4` grows 10%, from 4.00 ms to 4.42 ms: aggregating four keys hashes
four public keys, and each is wider.

### What these numbers are not

They are not the curves' floor. k256 is the like-for-like baseline, since all
three are RustCrypto curves, and P-384 and P-521 cost 10–15× more than it. Part
of that is the curves: a wider field makes every field multiplication dearer,
and a longer scalar takes more of them. Part is how much tuning each crate has
had. These runs do not separate the two.

Neither secp256k1 backend is tuned either. k256 is built without its
`precomputed-tables` feature, so every `k·G` takes the variable-base path.
Profiling libsecp256k1 after the context fix found redundant work rather than
overhead: `sign_solo` computes the signer's public key again on every call, and
`verify_single` computes `s·G` through the variable-base path instead of
libsecp256k1's generator table, separately from `e·P`. A 2-of-2 session makes
about 12 fixed-base and 15 variable-base multiplications.

On P-384, field inversion takes 14% of `sign_solo` and 35% of `verify_single`:
about 4 inversions per signature, 13 per verification and 111 per 2-of-2
session, at roughly 57 µs each. The fork stores points in affine form, so every
multiplication or addition ends in an inversion; where all 13 per verification
come from is not traced.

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