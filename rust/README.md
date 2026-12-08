# Rust fork: what retargeting musig2 actually requires

A generic-curve MuSig2 fork, built to answer one question: which of the
original crate's secp256k1 assumptions dissolve when the curve is a type
parameter, and which do not.

See `../RUST-CRATE-AUDIT.md` for the audit of musig2 0.1.1 itself, and
`../BITVM2-COUPLING.md` / `../BITVM-GC-COMMITTEE.md` for why this fork is a
measurement rather than a migration path.

## Run

```bash
cargo test          # 10 checks
cargo run --bin widths
```

## What the fork establishes

**The mechanical half works.** `elliptic-curve` already abstracts the order
(`Curve::ORDER`), the scalar type, and the point encoding
(`CompressedPointSize`). Deriving the six wire widths from a curve reproduces
the original crate's literals exactly for secp256k1:

```
secp256k1   n=256  scalar=32  point=33  secN=64  pubN=66  psig=32  sig=64
```

Those are `SEC_NONCE_SIZE`, `PUB_NONCE_SIZE`, `PARTIAL_SIGNATURE_SIZE` and
`SCHNORR_SIGNATURE_SIZE` as written. The test asserts it.

Notably, `elliptic-curve`'s own docs name P-521 as a case where the field width
is not a multiple of 8, so `CompressedPointSize` already handles the unaligned
case. The library anticipates it; the musig2 crate does not use it.

**The hash half does not.** SHA-256 produces 32 bytes. A 384-bit order needs
48; a 521-bit order needs 66.

```
curve          n bits    SHA-256   SHAKE256   bits unreachable
secp256k1         256         ok         ok             0
P-256             256         ok         ok             0
P-384             384 TOO NARROW         ok           128 bits
P-521             521 TOO NARROW         ok           265 bits
```

The fork implements both constructions and asserts they **disagree** — a test
named `shake256_is_a_prefix_extension_of_sha256_not_equal_to_it` exists precisely
to prevent a silent switch. Changing the output width changes the challenge, the
nonce coefficient, the key aggregation coefficients and the nonce itself. So a
wider-curve MuSig2 is a different scheme, not the same scheme with a parameter
changed.

There is also an API-level reason the two cannot be interchanged: SHA-256
implements `Digest` (fixed output), SHAKE256 implements `ExtendableOutput`
(variable output). The Rust trait system will not let one stand in for the
other.

**The scalar draw needs a different procedure on unaligned orders.**

```
curve          n bits    width    slack   P(draw >= n)
secp256k1         256      256        0       0.000000
P-384             384      384        0       0.000000
P-521             521      528        7       0.992188
```

A random scalar-width draw on P-521 lands at or above the order **99.2% of the
time**, because 66 bytes overshoots a 521-bit modulus by 7 bits. BIP-340's
range check, written for secp256k1 where it never fires, would reject almost
every key. Key generation must reduce instead.

## What this fork is not

It is not a working MuSig2 on P-384. The protocol is not implemented here —
only the width derivation and the hash analysis, which is where the answer was.
Building the full protocol generically would mean reimplementing key
aggregation, nonce generation, partial signing and aggregation against
`elliptic-curve`'s trait surface, and it would still not be compatible with
musig2 0.1.1 on any curve, because the hash differs.

That last point is the finding. The fork exists to show that the port is not a
parameter change, so building it would prove something already known.

## Dependencies

`elliptic-curve` 0.13, `k256`, `p256`, `p384`, `sha2`, `sha3`. All already
present in the workspace or vendored locally.

P-521 has no RustCrypto crate exposing `secp521r1` with this trait surface, so
its widths are stated rather than derived, and the test asserts the arithmetic
instead.
