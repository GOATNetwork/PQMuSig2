# Width analysis

What retargeting MuSig2 to a wider curve actually requires, and what it
changes. This was the README's body before the ciphersuites landed; it is kept
here because the reasoning behind `docs/CIPHERSUITES.md` starts from it.

The question came out of a Bitcoin post-quantum migration design: can the
MuSig2 implementation BitVM2 runs be moved off secp256k1 onto P-384 or P-521?
The audit of that crate concluded no: the upstream implementation is hardcoded
to secp256k1 at every point that matters. This repo built the generic version
anyway and measured what dissolved, what did not, and what it costs.

## The short answer

Most of musig2 0.1.1's secp256k1 coupling is mechanical and dissolves once the
curve is a type parameter. One part does not, and it is the part that matters.

**Dissolves:** wire widths, point serialization, the curve order.

**Does not dissolve:** the hash output width. SHA-256 produces 32 bytes. A hash
must be at least 48 bytes to reach every scalar of a 384-bit order, and at
least 66 for a 521-bit one. Any wider hash changes the challenge, the nonce
coefficient, the key aggregation coefficients and the nonce itself — so a
wider-curve MuSig2 is a *different scheme*, not the same scheme with a parameter
changed.

So the fork names those schemes. Each wide curve has a ciphersuite with its own
ID, `PQMuSig2-P384-SHA384-v0` and `PQMuSig2-P521-SHAKE256-v0`. Its hashes are
RFC 9380 constructions, domain-separated by that ID. `docs/CIPHERSUITES.md`
specifies them, with test vectors from an independent Python implementation.
secp256k1 stays BIP-327, byte for byte.

## What the measurements show

### The mechanical half works

Deriving the six wire widths from a curve reproduces musig2 0.1.1's hardcoded
literals exactly for secp256k1. A test asserts it:

```
secp256k1   n=256  scalar=32  point=33  secN=64  pubN=66  psig=32  sig=64
```

Those are `SEC_NONCE_SIZE`, `PUB_NONCE_SIZE`, `PARTIAL_SIGNATURE_SIZE` and
`SCHNORR_SIGNATURE_SIZE` as written in musig2 0.1.1. The fork's
`SEC_NONCE_SIZE` is now 97, BIP-327's format, which carries the public key.

Worth noting: `elliptic-curve`'s own documentation names P-521 as a case where
the field width is not a multiple of 8, so `CompressedPointSize` already handles
the unaligned case. The library anticipates it. The musig2 crate does not use it.

### The hash half does not

```
curve          n bits    SHA-256   SHAKE256   bits unreachable
secp256k1         256         ok         ok             0
P-256             256         ok         ok             0
P-384             384 TOO NARROW         ok           128 bits
P-521             521 TOO NARROW         ok           265 bits
```

This is [CVE-2024-31497](https://nvd.nist.gov/vuln/detail/CVE-2024-31497) as a
structural property. PuTTY generated P-521 ECDSA nonces from a 512-bit source
against a 521-bit modulus, leaving the top nine bits zero; roughly 60 signatures
recovered the key. musig2 0.1.1 on P-521 would be worse — 256 bits against 521
leaves 265 unreachable.

The fork implements both constructions and asserts they **disagree**, in
`the_two_constructions_disagree` (and, in the analysis crate,
`shake256_is_a_prefix_extension_of_sha256_not_equal_to_it`), specifically to
prevent a silent switch.

There is also an API-level reason they cannot be interchanged: SHA-256 implements
`Digest` (fixed output), SHAKE256 implements `ExtendableOutput` (variable
output). Rust will not let one stand in for the other.

### Unaligned orders need a different draw procedure

```
curve          n bits    width    slack   P(draw >= n)
secp256k1         256      256        0       0.000000
P-384             384      384        0       0.000000
P-521             521      528        7       0.992188
```

A random scalar-width draw on P-521 lands at or above the order **99.2% of the
time**, because 66 bytes overshoots a 521-bit modulus by 7 bits. BIP-340's range
check, written for secp256k1 where it never fires, would reject almost every
key. Key generation must reduce instead.

This also corrects an error in earlier work on this question: P-521's group
order is *not* its field prime. The order is a 521-bit prime distinct from
p = 2⁵²¹ − 1. The width analysis is unaffected, but any bound derived from that
identity was wrong.

## The larger point

The audit of the crate BitVM2 uses found couplings below it: Taproot sighashing
and witness format, deterministic nonces folded into a consensus hash, BIP-32 key
derivation. Those are consensus-level and protocol-level constraints.

No amount of retargeting musig2 addresses them. Any proposal that frames "port
MuSig2 to P-521" as a library upgrade is missing the layer that matters.

