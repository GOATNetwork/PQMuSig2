# Ciphersuites

MuSig2 on a curve other than secp256k1 cannot reuse BIP-327's hashes. They are
32 bytes wide, and the order of P-384 or P-521 is wider. Any wider hash changes
the challenge, the nonce coefficient, the key aggregation coefficients and the
nonce, so the result is a different scheme. This document names those schemes
and pins them down: one ciphersuite per curve, each with an ID, a hash
construction and test vectors.

The wide suites are version 0. They may change, and nothing here promises
interoperability with anything else. The secp256k1 suite is BIP-327 and does
not change.

## The suites

| ID | Curve | Construction | B | L | k |
|---|---|---|---:|---:|---:|
| `BIP327` | secp256k1 | BIP-340 tagged SHA-256 | 32 | 32 | 128 |
| `PQMuSig2-P384-SHA384-v0` | P-384 | RFC 9380 `expand_message_xmd`, SHA-384 | 48 | 72 | 192 |
| `PQMuSig2-P521-SHAKE256-v0` | P-521 | RFC 9380 `expand_message_xof`, SHAKE256 | 66 | 98 | 256 |

`B` is the scalar width in bytes, `L` the length hashed before reduction to a
scalar, and `k` the target security level in bits. Each backend feature selects
exactly one suite: `secp256k1` and `k256` select `BIP327`, `p384` and `p521` the
wide ones. `musig2::ciphersuite::ID` names the active one.

## Hash functions

Every protocol hash takes a tag and a message and returns one of two things.

**`BIP327`.** As BIP-340 defines them:

- `H_bytes(tag, m) = SHA256(SHA256(tag) || SHA256(tag) || m)`
- `H_scalar(tag, m) = int(H_bytes(tag, m)) mod n`

The suite ID is not hashed, so the output is BIP-327's byte for byte.

**Wide suites.** With `expand_message` the suite's RFC 9380 expander:

- `DST = ID || "/" || tag`, in ASCII, e.g. `PQMuSig2-P384-SHA384-v0/MuSig/nonce`
- `H_bytes(tag, m) = expand_message(m, DST, B)`
- `H_scalar(tag, m) = OS2IP(expand_message(m, DST, L)) mod n`

`H_scalar` is RFC 9380 `hash_to_field(m, 1)` with the field taken to be the
scalar field, `m = 1`, and `L = ceil((ceil(log2(n)) + k) / 8)`. A library that
implements `hash_to_field` for a curve's scalar field computes it unchanged; the
Rust crate uses `elliptic-curve`'s `hash2curve`.

The expander appends the DST's length itself, so DSTs need no further framing.
Every DST is under 255 bytes, so the oversize-DST rule never applies.

## Which output each tag uses

| Tag | Output | Used for |
|---|---|---|
| `KeyAgg list` | bytes | `L` in KeyAgg, the hash of the key list |
| `KeyAgg coefficient` | scalar | `a_i = H_scalar(tag, L ‖ pk_i)` |
| `MuSig/aux` | bytes | masks the secret key in NonceGen |
| `MuSig/nonce` | scalar | `k_1`, `k_2` in NonceGen |
| `MuSig/noncecoef` | scalar | `b` |
| `BIP0340/challenge` | scalar | `e` |
| `BIP0340/aux` | bytes | masks the secret key in single-signer signing |
| `BIP0340/nonce` | scalar | the single-signer nonce |

Two tags are outside the suites. `BIP0340/batch` seeds the random weights of
batch verification; the seed never leaves the verifier, so it stays SHA-256 on
every curve. `TapTweak` is taproot's, and the taproot tweak exists only on
secp256k1.

## Encodings

All integers are big-endian.

| Item | Encoding | P-384 | P-521 |
|---|---|---:|---:|
| scalar, partial signature | `B` bytes | 48 | 66 |
| point | SEC1 compressed, `02`/`03` ‖ x | 49 | 67 |
| x-only point | x | 48 | 66 |
| public nonce | two points | 98 | 134 |
| aggregate nonce | two points; infinity is `B + 1` zero bytes | 98 | 134 |
| secret nonce | `k_1 ‖ k_2 ‖ pk` | 145 | 199 |
| signature | `x(R) ‖ s` | 96 | 132 |

## The algorithms

BIP-327 and BIP-340 apply as written, with three substitutions:

1. Each hash is the suite's `H_bytes` or `H_scalar`, by the table above.
2. Every 32-byte width becomes `B`: the random input `rand'` to NonceGen,
   `aux_rand` in single-signer signing, and every scalar and coordinate.
3. NonceGen's length prefixes take the actual widths: `len(pk)` is `B + 1` and
   `len(aggpk)` is `B`.

As in the rest of this crate, a nonce that hashes to zero becomes 1, in
NonceGen and in single-signer signing, where BIP-327 and BIP-340 fail. The
probability is about `2^-384` or `2^-521`.

## Why L and not B

A uniform integer reduced mod `n` is biased unless the input is much wider than
`n`. RFC 9380 picks `L` so the bias is below `2^-k` for every `n` of that size.

For these two orders the extra bytes add little. Both lie just below a power of
two, so a `B`-byte hash is already close to uniform:

| Curve | `2^bits - n` | bias at `B` | bias at `L` |
|---|---:|---:|---:|
| secp256k1 | 2^128.3 | 2^-127.7 | (suite uses `B`) |
| P-384 | 2^189.8 | 2^-194.2 | 2^-194.5 |
| P-521 | 2^258.5 | 2^-262.5 | 2^-265.0 |

Bias is the statistical distance from uniform. The suites use `L` anyway, so
the bound comes from the construction rather than from the shape of each
order, and a stock `hash_to_field` computes the scalar unchanged.

## Choice of hash

P-384 uses SHA-384, as RFC 9380's P-384 suites do (`P384_XMD:SHA-384_SSWU_RO_`).

P-521 uses SHAKE256. RFC 9380's own P-521 suites use `expand_message_xmd` with
SHA-512 (`P521_XMD:SHA-512_SSWU_RO_`), which works just as well: the expander reaches any length, so
SHA-512's 64-byte digest does not limit it. SHAKE256 continues the choice this
fork made for P-521 before the suites existed. It can be revisited before a
version 1, which would change the ID.

## Test vectors

`musig2/src/test_vectors/suite_p384_vectors.json` and
`suite_p521_vectors.json` hold, per suite:

- the DST of every tag
- `H_bytes` and `H_scalar` for every tag on three messages (empty, `abc`, and
  300 bytes)
- key aggregation on four key lists, including repeated keys, with every
  coefficient
- four NonceGen cases, with and without a secret key, aggregate key, message
  and extra input
- four signing sessions, from one to three signers, two with tweaks. Each
  records the public nonces, aggregate nonce, `b`, `R`, `e`, the partial
  signatures and the signature.
- three single-signer signatures

`musig2/reference/suites.py` generates them. It is written in Python with the
standard library only, from this document, and shares no code with the crate.
Before writing anything it checks its expanders against the 60
`expand_message` vectors in RFC 9380 Appendix K
(`musig2/reference/rfc9380_expand_vectors.json`), and it verifies every
signature it produces.

```bash
python3 -I musig2/reference/suites.py            # write the vectors
python3 -I musig2/reference/suites.py --check    # compare with the files
cargo test -p musig2 --no-default-features --features p384 --test suite_vectors
cargo test -p musig2 --no-default-features --features p521 --test suite_vectors
```

`musig2/tests/suite_vectors.rs` runs every case through the crate's public API.

What the agreement does and does not show: two implementations, one in Rust
over RustCrypto and one in Python over `hashlib`, compute the same values from
the same description. Both were written by the same author, so a misreading of
BIP-327 shared by both would pass. RFC 9380's vectors cover `expand_message_xmd`
only with SHA-256 and SHA-512; SHA-384 goes through the same code. On
secp256k1 the official BIP-327 vectors still pass
(`musig2/tests/bip327_vectors.rs`).

## What changed

Every hash output on P-384 and P-521 differs from earlier builds, which used
BIP-340-style tagged SHA-384 and SHAKE256. Keys, nonces and signatures from
those builds do not verify under the suites. secp256k1 output is unchanged.

`musig2::widths::hasher()` is gone, because the protocol no longer chooses a
`Hasher`. `musig2::hash` keeps the tag strings, the tagged SHA-256 that the
`BIP327` suite, the taproot tweak and batch verification use, and the `Hasher` implementations
with `hasher_for_order`, which its tests still check.
