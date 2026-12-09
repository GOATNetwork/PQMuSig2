# Performance across curves

Measurements from `vendor/musig2/benches/curves.rs`, run with criterion on this
machine. Reproduce with:

```bash
cd vendor/musig2
cargo bench --features rand                                    # secp256k1
cargo bench --no-default-features --features p384,rand --bench curves
```

## Results

| Operation | secp256k1 | P-384 | Ratio |
|---|---:|---:|---:|
| `sign_solo` | 173.73 µs | 2.5626 ms | **14.8×** |
| `verify_single` | 260.25 µs | 3.4539 ms | **13.3×** |
| `key_agg_4` | 452.47 µs | 3.9352 ms | **8.7×** |
| `hash_sha256_32` | 300.03 ns | 280.63 ns | 0.94× |
| `hash_shake256_48` | 2.0576 µs | 1.1354 µs | 0.55× |
| `hash_boxed_dispatch` | 299.77 ns | 1.1925 µs | 3.98× |

Times are criterion medians. The hash rows are not directly comparable across
curves: on secp256k1 `hash_boxed_dispatch` selects SHA-256, on P-384 it selects
SHAKE256, so the two rows measure different hashers. They are listed together
only to show what each backend actually pays.

## Three findings

### 1. The trait abstraction costs nothing

On secp256k1, `hash_boxed_dispatch` (299.77 ns) and `hash_sha256_32` (300.03 ns)
are within 0.1% of each other. Dynamic dispatch through `Box<dyn Hasher>` is not
measurable at this scale.

That matters because the abstraction buffers the message rather than streaming
into SHA-256's internal state, which costs a copy per update. For the volumes
involved — a few dozen bytes per signature — the copy is unmeasurable, and the
dispatch on top of it is too.

### 2. P-384 is an order of magnitude slower, not 1.5×

Scalar width grows 1.5× (32 to 48 bytes). Signing time grows **14.8×**.

The gap is not the width. It is that the vendored `secp` fork does unoptimized
double-and-add: `point_mul` loops over the scalar's bits with no windowing, and
P-384's scalars are 521/384 bits against secp256k1's heavily-optimized
libsecp256k1 or k256 assembly. The comparison is between a tuned implementation
and a reference one, and it should be read that way.

What the number does establish is the shape of the cost: retargeting is not
free, and the curve arithmetic dominates. A production P-384 path would need the
same attention secp256k1 has had for fifteen years.

### 3. SHAKE256 is not free either

`hash_shake256_48` runs at 1.1–2.1 µs against SHA-256's 0.28–0.30 µs — roughly
4–7× slower for the same input. That is the price of a variable-width XOF, and
it is paid on every hash in the protocol: challenge, nonce, coefficients.

For a scheme that hashes dozens of times per signature, this is not a rounding
error. It is part of why the hash switch cannot be treated as a parameter change.

## Protocol correctness, not just compile status

Compiling is not working, so both backends run the full MuSig2 protocol as an
integration test:

```
vendor/musig2
  secp256k1  lib 33 passed        protocol e2e 5 passed
  k256       lib 33 passed
  P-384      lib 18 passed        solo e2e 5 passed   protocol e2e 6 passed

vendor/secp
  secp256k1  16 passed
  k256       18 passed
  p384       11 passed
```

The P-384 lib count is lower than secp256k1's because the crate's own test
modules embed secp256k1 vectors — BIP-340 CSV rows, fixed 32- and 64-byte arrays
— and are gated out under the `p384` feature. Patching them would mean
rewriting them. P-384 coverage lives in `tests/p384_e2e.rs` and
`tests/p384_musig2.rs` instead, which exercise the real path rather than fixed
vectors.

Eight modules are gated: `bip340`, `key_agg`, `nonces`, `rounds`, `signing`,
`deterministic`, `key_sort`, `sig_agg`. Each carries a comment saying why.

The protocol tests run 2-of-2, 3-of-3 and 5-of-5 sessions: key aggregation,
two-round nonce exchange, partial signing, partial verification, aggregation,
and verification under the aggregate public key. On P-384 the aggregate is 96
bytes; on secp256k1 it remains 64, asserted explicitly so a width regression
cannot pass silently.

One test is worth naming: `aggregate_differs_per_session` signs the same message
twice and asserts the signatures differ. If the nonce stopped entering the hash,
the two would match — a failure mode a width bug could plausibly cause and that
no other check would catch.

## What is not measured

- **These are not the latest numbers.** This document predates the P-521
  backend and the six defect fixes. Current results are in `FOUR-CURVES.md`,
  which has both solo signing and the full 2-of-2 protocol across all four
  backends, plus party counts from 3 to 21.

  Two specific corrections to what follows. An earlier revision claimed no
  RustCrypto crate exposes secp521r1 with the `elliptic-curve` trait surface;
  that was wrong, the `p521` crate has existed since 2018, and the real
  obstacle was version skew. A later one claimed P-521 had no backend at all;
  it does, and signs and verifies end-to-end.

  The hash-selection note below is also superseded: P-384 now selects SHA-384,
  the FIPS-approved pairing, rather than SHAKE256 at 48 bytes.
- **No constant-time measurement.** The P-384 reduction defers to
  `elliptic-curve`'s `Reduce` rather than porting the original's hand-rolled
  circuit. Timing side channels are out of scope for a criterion benchmark.
- **No multi-signer throughput.** `key_agg_4` measures aggregation cost, not a
  full MuSig2 session with N signers.
- **Single machine, single run.** Criterion's confidence intervals are shown;
  run-to-run variance across sessions is not.

## A bug the benchmark found

`key_agg_4` panicked on P-384 before the fix:

```
thread 'main' panicked at vendor/secp/src/points.rs:129:
called `Result::unwrap()` on an `Err` value: TryFromSliceError(())
```

`Point::serialize` returned `[u8; 33]` and unwrapped the conversion. On P-384 a
compressed point is 49 bytes, so the unwrap failed. The original code path was
correct for secp256k1 and panics on a wider curve rather than failing cleanly —
which is the failure mode worth naming, because a panic in a serialization path
is how a width bug escapes review.

Fixed by splitting `serialize`, `MaybePoint::serialize` and the two `From` impls
per backend. The secp256k1 and k256 suites still pass unchanged (18 and 16
tests).

This is the argument for benchmarking rather than reasoning: the compile succeeded,
the unit tests passed, and the benchmark found a panic that neither had.