# Performance across curves

Measurements from `musig2/benches/curves.rs`, run with criterion on main after
the ciphersuites (9798e82): one pinned core of a shared Xeon Platinum 8375C,
rustc 1.100, 2026-12-09. Reproduce with:

```bash
cd musig2
cargo bench --features rand --bench curves                     # libsecp256k1
for f in k256 p384 p521; do
  cargo bench --no-default-features --features $f,rand --bench curves
done
```

`docs/FOUR-CURVES.md` has the full 2-of-2 session stages from
`benches/protocol.rs`.

## Results

| Operation | libsecp256k1 | k256 | P-384 | P-521 | P-384 ÷ k256 | P-521 ÷ k256 |
|---|---:|---:|---:|---:|---:|---:|
| `sign_solo` | 67.178 µs | 153.24 µs | 1.7326 ms | 1.9683 ms | **11.3×** | **12.8×** |
| `verify_single` | 92.942 µs | 161.25 µs | 2.2163 ms | 2.2162 ms | **13.7×** | **13.7×** |
| `key_agg_4` | 138.77 µs | 300.27 µs | 3.9985 ms | 4.4150 ms | **13.3×** | **14.7×** |
| `hash_sha256_32` | 245.08 ns | 232.37 ns | 246.16 ns | 233.54 ns | 1.06× | 1.01× |
| `hash_shake256_48` | 1.2110 µs | 1.1266 µs | 1.1570 µs | 1.1088 µs | 1.03× | 0.98× |
| `hash_boxed_dispatch` | 237.07 ns | 255.40 ns | 539.00 ns | 1.2747 µs | 2.11× | 4.99× |

Times are criterion medians. The libsecp256k1 column was measured after the
context fix described at the end of this document. k256 is the like-for-like
baseline: it, `p384` and
`p521` are all RustCrypto crates. The hash rows are not directly comparable
across curves: `hash_boxed_dispatch` selects SHA-256 on secp256k1, SHA-384 on
P-384 and SHAKE256 on P-521, so each column measures a different hasher. They
are listed together only to show what each backend's `hash` module pays. The
protocol no longer calls that module; it hashes through
`ciphersuite::TaggedHash` (`docs/CIPHERSUITES.md`).

## Three findings

### 1. The trait abstraction costs nothing

On secp256k1, `hash_boxed_dispatch` (237.07 ns) and `hash_sha256_32` (245.08 ns)
are within 3% of each other, and the dispatched one is the faster: noise.
Dynamic dispatch through `Box<dyn Hasher>` is not measurable at this scale.

That matters because the abstraction buffers the message rather than streaming
into SHA-256's internal state, which costs a copy per update. For the volumes
involved — a few dozen bytes per signature — the copy is unmeasurable, and the
dispatch on top of it is too.

### 2. P-384 is an order of magnitude slower, not 1.5×

Scalar width grows 1.5× (32 to 48 bytes). Signing time grows **11.3×** against
k256, and verification **13.7×**. P-521 widens scalars 2.06× and costs
12.8× to sign and 13.7× to verify.

An earlier revision blamed the gap on the vendored `secp` fork doing
unoptimised double-and-add. That was wrong: the P-384 and P-521 backends
multiply through RustCrypto's `p384` and `p521` crates, the same family as
k256. Part of the gap is the curves themselves: a wider field makes every field
multiplication dearer, and a longer scalar takes more of them. Part is how much
tuning each crate has had. These runs do not separate the two.

What the number does establish is the shape of the cost: retargeting is not
free, and the curve arithmetic dominates. A production P-384 path would need the
same attention secp256k1 has had for fifteen years.

### 3. SHAKE256 is not free either

`hash_shake256_48` runs at 1.11–1.21 µs against SHA-256's 0.23–0.25 µs, roughly
5× slower for the same input. That is the price of a variable-width XOF. On
P-521 it is paid on every hash in the protocol: challenge, nonce, coefficients.
P-384's suite uses SHA-384 instead, at 539 ns in `hash_boxed_dispatch`.

For a scheme that hashes dozens of times per signature, this is not a rounding
error. It is part of why the hash switch cannot be treated as a parameter change.

## Protocol correctness, not just compile status

Compiling is not working, so every backend runs the full MuSig2 protocol as an
integration test:

```
musig2
  secp256k1  lib 45 passed        protocol e2e 5 passed
  k256       lib 45 passed        protocol e2e 5 passed
  P-384      lib 20 passed        solo e2e 5 passed   protocol e2e 6 passed
  P-521      lib 20 passed        solo e2e 6 passed   protocol e2e 4 passed

secp
  secp256k1  16 passed
  k256       18 passed
  p384       12 passed
  p521       14 passed
```

The P-384 and P-521 lib counts are lower than secp256k1's because the crate's
own test modules embed secp256k1 vectors — BIP-340 CSV rows, fixed 32- and
64-byte arrays — and are gated out under the `p384` and `p521` features.
Patching them would mean rewriting them. Wide-curve coverage lives in
`tests/p384_e2e.rs`, `tests/p384_musig2.rs`, their P-521 counterparts and
`tests/suite_vectors.rs` instead, which exercise the real path rather than
fixed vectors.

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

- **Two earlier claims were wrong.** An earlier revision claimed no
  RustCrypto crate exposes secp521r1 with the `elliptic-curve` trait surface;
  that was wrong, the `p521` crate has existed since 2018, and the real
  obstacle was version skew. A later one claimed P-521 had no backend at all;
  it does, and signs and verifies end-to-end.
- **No constant-time measurement.** The P-384 reduction defers to
  `elliptic-curve`'s `Reduce` rather than porting the original's hand-rolled
  circuit. Timing side channels are out of scope for a criterion benchmark.
- **No benchmark beyond 2-of-2.** `benches/protocol.rs` times a 2-of-2
  session (`docs/FOUR-CURVES.md`); sessions of 3 to 21 parties are only timed
  as unoptimised test runs.
- **Single machine, single run.** The machine was shared and under load, so
  expect run-to-run variance beyond criterion's confidence intervals.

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

## A bug the profiler found

libsecp256k1 was no faster than k256, though it is the more optimised library.
`perf` showed why: about 40% of the samples in `sign_solo` and `verify_single`
went to building and randomising a fresh libsecp256k1 context.

`secp` 0.3.0 declared the context as

```rust
pub(crate) const LIBSECP256K1_CTX: Lazy<secp256k1::Secp256k1<secp256k1::All>> =
    Lazy::new(secp256k1::Secp256k1::new);
```

A `const` is inlined at every use, so each use got its own `Lazy` and ran
`Secp256k1::new()` again. Upstream secp 0.7.0 made it a `static`; so does this
fork now. On libsecp256k1, `sign_solo` fell from 164.90 µs to 67.178 µs,
`verify_single` from 203.04 µs to 92.942 µs and a 2-of-2 session from 2.1611 ms
to 1.0641 ms. The other backends never touch the context.

