# Provenance

What this repository is derived from, and what was changed.

## Derivation

| Component | Source | Version | License |
|---|---|---|---|
| `musig2` | [conduition/musig2](https://github.com/conduition/musig2) | 0.1.1 | Unlicense |
| `secp` | [conduition/secp](https://github.com/conduition/secp) | 0.3.0 | Unlicense |

Both are public domain. This fork inherits that status, and the upstream
authors retain no obligations to attribute *to* under the license — the
attribution here is a matter of accuracy rather than compliance.

The crates are vendored rather than depended on because the fork modifies their
internals: the `secp` curve abstraction gained two backends, and `musig2`'s
widths and hash selection became derived rather than literal.

## Why a new repository rather than a GitHub fork

A GitHub fork signals intent to contribute changes back. This fork will not:

- it changes the hash construction on every curve wider than secp256k1, which
  produces signatures incompatible with upstream by design
- the `secp` abstraction is restructured around a `CurveBackend` alias that
  upstream does not have
- two of upstream's test modules are gated out per backend rather than
  generalised, because they embed secp256k1 vectors

Those are not changes upstream would accept, so a fork link would misrepresent
the relationship. The convention for a divergent derivative is a separate
repository with the source named, which is what this is.

## What changed in `secp`

| Area | Change |
|---|---|
| Backends | `p384` and `p521` features added alongside `secp256k1` and `k256` |
| Layout | per-curve code moved into `src/backend/`, one module per curve (`secp256k1`, which serves both secp256k1 backends, `p384`, `p521`); upstream's secp256k1 constants, serialization and reduction now live in `backend/secp256k1.rs` |
| `CurveBackend` | type alias selecting the active curve, replacing direct `k256` references |
| Widths | `SCALAR_BYTES`, `COMPRESSED_POINT_BYTES` and `UNCOMPRESSED_POINT_BYTES` derived per backend rather than fixed at 32, 33 and 65; hex, `Debug`, serde, array conversions and zero and infinity detection use them |
| `k256::EncodedPoint` from `MaybePoint` | encodes the point, or infinity as the SEC1 identity. Upstream secp 0.7.0 cuts off the tag byte and panics |
| `scalar_from_be` | per-backend construction; P-521 reduces rather than range-checks |
| `Point::serialize` | per-backend widths; P-521 compressed at 67 bytes |
| `Point::serialize_xonly` | per-backend widths |
| `Point::lift_x` | per-backend decompression |
| `secp256k1::Scalar` conversion | a zero scalar no longer panics, from upstream secp 0.7.0 |
| libsecp256k1 context | a `static`, not a `const`, so it is built once rather than at every use. From upstream secp 0.7.0 |
| `MaybeScalar * G` | uses the generator path, `base_point_mul`, instead of multiplying `G` as an ordinary point |
| `reduce_from` | per-backend: `MaybeScalar` delegates to `elliptic-curve`'s `Reduce`; `Scalar` computes `(z mod (n-1)) + 1` with `crypto-bigint` |
| Test modules | secp256k1-specific modules gated per backend, each with a comment |

The reduction paths for P-384 and P-521 defer to `elliptic-curve` rather than
porting upstream's hand-rolled constant-time circuit. That is a deliberate
trade, recorded in `ADVERSARIAL.md`.

## What changed in `musig2`

| Area | Change |
|---|---|
| `widths` module | new; derives every wire width from the backend |
| `hash` module | new `Hasher` trait with SHA-256, SHA-384, SHA-512 and SHAKE256 implementations, and `hasher_for_order` |
| `ciphersuite` module | new; one hash suite per curve. BIP-327 on secp256k1; RFC 9380 under a suite ID on P-384 and P-521 |
| Hash call sites | every protocol hash routed through `ciphersuite` |
| `hash_pubkeys` | was hardcoded to SHA-256; now derives |
| Nonce binding | length prefixes were hardcoded 33/32; now derive |
| Wire serialization | four hardcoded widths fixed |
| Taproot tweak | gated to the secp256k1 curve (`secp256k1` and `k256` backends) |
| Backends | `p384` and `p521` features |
| `SecNonce` | carries the signer's public key; signing rejects a mismatch. From upstream 0.1.2 |
| Nonce generation | absent inputs encoded as BIP-327 specifies. From upstream 0.1.2 |
| Tweaks | accept zero. From upstream 0.4.1 |
| `KeyAggContext::new` | an empty key set is an error, not a panic |
| `Keypair` | new; carries the public key, derived once. Signing and nonce functions take `impl Into<Keypair>`, so a bare secret key still works |
| `deterministic` | gated to the secp256k1 curve; it panicked on P-384 and P-521 |

The public API is musig2 0.1.1's except for the BIP-327 changes ported from
later upstream releases. `SecNonce::new`, `SecNonce::random` and the
`SecNonceBuilder` constructors (`from_pubkey`, `from_seckey`) take the signer's
key; `SecNonce::build` is now `build_with_pubkey` or `build_with_seckey`.
`FirstRound::new` returns `RoundSetupError`, signing can return
`SigningError::SecNoncePubkeyMismatch`, and the tweak methods take
`MaybeScalar`. A `SecNonce` stored by an earlier build needs the signer's public
key appended.

## Compatibility

**secp256k1 output is byte-identical to BIP-327/BIP-340.** This is asserted, not
assumed:

- `secp256k1_selects_sha256_and_stays_byte_compatible` compares the tagged
  digest against the BIP-340 construction byte for byte
- `secp256k1_musig2` passes, including the BIP-340 test vectors

**Every other curve is a different scheme.** The hash construction differs, so
the challenge, the nonce coefficient, the key-aggregation coefficients and the
nonce itself all differ. A musig2 signature on P-384 or P-521 is not compatible
with musig2 0.1.1 on any curve. `docs/CIPHERSUITES.md` specifies each of those
schemes as a named ciphersuite, with test vectors.

That was the finding this work started from, and building the generic version
confirmed it rather than changed it.

## Known defects

See `ADVERSARIAL.md`. Fifteen defects were found and fixed; three remain
open. The fixed defects changed output on P-384 and P-521, so signatures
produced by earlier builds of those backends are incompatible.

## Dependency versions

The workspace does not carry one version of every dependency, and that is
deliberate rather than accidental.

| Package | `elliptic-curve` | `sha3` |
|---|---|---|
| `analysis` (`pqmusig2-analysis`) | 0.14.3 | not used |
| `secp`, `musig2` | 0.13.8 | 0.10.9 |

The forked crates are pinned to 0.13 because that is the line `p521` 0.13.3
belongs to. The 0.14 line of `p521` requires `elliptic-curve` 0.14, and `secp`'s
abstraction is built around 0.13's trait surface. Moving the fork to 0.14 would
mean reconciling `k256`, `p384` and `p521` under one version and re-checking the
`CurveBackend` alias against a changed trait surface.

The analysis crate moved to 0.14 independently, which surfaced two
breaking changes worth recording:

**SHAKE left the `sha3` crate.** In 0.12.0, `Shake`, `Shake128` and `Shake256`
moved to a separate `shake` crate — RustCrypto/hashes#869, merged 2026-05-15. The
type aliases and the `ExtendableOutput` surface are unchanged, so only the import
path moved. `musig2` is unaffected because it stays on `sha3` 0.10, where
SHAKE is still present.

**`generic-array` was replaced by the `array` crate.** `elliptic_curve::
generic_array` no longer exists. The code that needed it wanted a compressed
point size, which 0.14 already exposes as `sec1::CompressedPoint<C>` — so the fix
was to use the alias rather than to name the array type. The `ModulusSize` bound
is still required on both functions that compute a compressed size.

## Upstream status

The fork is based on `conduition/musig2` 0.1.1 and `secp` 0.3.0. Upstream has
since released musig2 0.1.2 and 0.4.1 and secp 0.7.0. Their BIP-327 and panic
fixes are ported here, as listed above; nothing else from them is tracked.