# Forking musig2 and switching the curve: what it took

I forked the real crate — `musig2` 0.1.1 and `secp` 0.3.0, vendored under
`vendor/` — and switched it to P-384. It compiles and its tests pass. This is
the record of what that required, and what it revealed.

## Status

> **This document is a record of the P-384 stage only.** It describes the state
> when P-384 first worked, before P-521 was attempted and before the defect
> fixes. The claims below were true when written and some are not true now.
> Current results are in `../../FOUR-CURVES.md`; current defects in `../../ADVERSARIAL.md`.
> It is kept because the sequence of couplings encountered is the useful part,
> and that does not change.

At the P-384 stage:

```
vendor/secp
  cargo test --no-default-features --features p384      11 passed, 0 failed
  cargo test --no-default-features --features k256     18 passed, 0 failed
  cargo test --no-default-features --features secp256k1 16 passed, 0 failed
```

The P-384 library compiled and its tests passed, including `n*G == O`. Both
original backends still built and still passed their own suites unchanged.

The `secp` demo binary (`main.rs`) did not compile under P-384; it is a CLI
example, not the library.

The claim that `musig2` itself was untouched at this stage was true then and is
false now. musig2 has since been modified in ten places: the `widths` module,
the `Hasher` trait, ten hash call sites, four wire-serialization widths, and the
taproot gating. See `../../PROVENANCE.md`.

## The couplings, in the order I hit them

### 1. The feature list has no wider curve

`secp`'s only two features are `secp256k1` and `k256` — two bindings to the
same 256-bit curve. Added a `p384` feature and a `pub use p384 as k256` alias
so the 158 `k256::` sites compile unchanged.

That alias is a measurement device, not a design. It works only because P-384
and secp256k1 share the `elliptic-curve` trait surface.

### 2. Wire widths are literals

`SEC_NONCE_SIZE = 64`, `PUB_NONCE_SIZE = 66`, `PARTIAL_SIGNATURE_SIZE = 32`,
`SCHNORR_SIGNATURE_SIZE = 64`, point serialization `[u8; 33]`. Each became a
per-backend const or a split method.

### 3. The scalar reduction circuit is 32-bit and cannot be widened

`reduce_from_internal` is a hand-rolled constant-time modular reduction built
around `MAX_U256`, a 32-byte all-ones array, and `xor_arrays`. It is not
parameterisable.

My first attempt made `reduce_from` generic over the width, `&[u8; N]`. That
does not work: `TryFrom<&[u8; N]>` into `&[u8; 32]` is not provable at compile
time. So the backends now have separate entry points — `&[u8; 32]` and
`&[u8; 48]` — and the P-384 one defers to `elliptic-curve`'s `Reduce`.

**That deferral is the significant trade.** The P-384 path no longer uses the
original's reduction circuit. It is constant-time by construction, but it is a
different codebase from the one under audit. A fork that swaps the reduction has
swapped the thing being reviewed.

### 4. The generator is stated as bytes, for a specific curve

This one the earlier audit did not catalogue, and it is the clearest example of
why "just change the parameters" does not work.

`GENERATOR_POINT_BYTES` is a 65-byte literal holding **secp256k1's** base point.
Under P-384 it is parsed as a P-384 point and fails, because those coordinates
belong to a different curve. Not a width problem — a *curve identity* problem.

Added a 97-byte P-384 generator, taken from `p384::ProjectivePoint::GENERATOR`
rather than transcribed. Also needed `TryFrom<&[u8; 97]> for Point`, since only
33 and 65 were implemented.

### 5. The test suite is secp256k1-specific throughout

The crate's own tests assume 32-byte scalars, reference `CURVE_ORDER_BYTES` and
`MAX_U256` directly, and use operators implemented only for that backend — 28
errors under P-384. Patching them would mean rewriting them, so they are gated
out under P-384 and replaced by `src/p384_tests.rs`, which checks what matters
for a port:

- generator has order n (`(n-1)*G + G == infinity`)
- scalars round-trip at 48 bytes
- reduction is correct at n, at n−1, and below n
- point arithmetic is consistent (`2G == G + G`, `3G` either way)
- widths are P-384's, asserted *not* to be secp256k1's

It does not check constant-time behaviour, and no unit test can.

## What this confirms about the audit

`RUST-CRATE-AUDIT.md` listed five hardcoded couplings. Doing the retargeting
adds a sixth — the generator — and sharpens the first three:

- The width coupling is not one constant. It is `[u8; 32]` in return types,
  parameter types, array literals and circuits. Several sites cannot be made
  generic because the surrounding code assumes a fixed width.
- The coupling is **structural, in types and circuits, not merely in constants.**
- The parts that resist rewriting are exactly the parts carrying the security
  properties: the constant-time reduction and the curve's own base point.

## What this does not change

**`musig2` is untouched.** The nonce hash — SHA-256 fixed at 32 bytes, with
precomputed tag digests — lives in `musig2/src/nonces.rs` and
`tagged_hashes.rs`, and was not modified.

So a compiling, testing P-384 `secp` does not yield a secure P-384 MuSig2. The
nonce would still be drawn from 256 bits of output against a 384-bit modulus,
leaving 128 bits of the nonce range unreachable. That is
[CVE-2024-31497](https://nvd.nist.gov/vuln/detail/CVE-2024-31497) as a
structural property, and fixing it changes every hash in the protocol — which
makes the result a new scheme, not a retargeted one.

The curve layer was the tractable half. The hash layer is the one that matters,
and it cannot be fixed by parameter change.

## Reproducing

```bash
cd vendor/secp
cargo test --no-default-features --features p384       # 11 passed
cargo test --no-default-features --features k256      # 18 passed
cargo test --no-default-features --features secp256k1 # 16 passed
```

Nothing is committed. The vendored crates and all edits are in the working tree.