# Provenance

What this repository is derived from, and what was changed.

## Derivation

| Component | Source | Version | License |
|---|---|---|---|
| `vendor/musig2` | [conduition/musig2](https://github.com/conduition/musig2) | 0.1.1 | Unlicense |
| `vendor/secp` | [conduition/secp](https://github.com/conduition/secp) | 0.3.0 | Unlicense |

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
| `CurveBackend` | type alias selecting the active curve, replacing direct `k256` references |
| Widths | `SCALAR_BYTES` derived per backend rather than fixed at 32 |
| `scalar_from_be` | per-backend construction; P-521 reduces rather than range-checks |
| `Point::serialize` | per-backend widths; P-521 compressed at 67 bytes |
| `Point::serialize_xonly` | per-backend widths |
| `Point::lift_x` | per-backend decompression |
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
| Hash call sites | 10 sites routed through the abstraction |
| `hash_pubkeys` | was hardcoded to SHA-256; now derives |
| Nonce binding | length prefixes were hardcoded 33/32; now derive |
| Wire serialization | four hardcoded widths fixed |
| Taproot tweak | gated to the secp256k1 curve (`secp256k1` and `k256` backends) |
| Backends | `p384` and `p521` features |

The public API is unchanged. No new types, no renamed functions, no altered
signatures. A caller who upgrades from musig2 0.1.1 on secp256k1 sees no
difference.

## Compatibility

**secp256k1 output is byte-identical to BIP-327/BIP-340.** This is asserted, not
assumed:

- `secp256k1_selects_sha256_and_stays_byte_compatible` compares the tagged
  digest against the BIP-340 construction byte for byte
- `secp256k1_musig2` passes, including the BIP-340 test vectors

**Every other curve is a different scheme.** The hash construction differs, so
the challenge, the nonce coefficient, the key-aggregation coefficients and the
nonce itself all differ. A musig2 signature on P-384 or P-521 is not compatible
with musig2 0.1.1 on any curve.

That was the finding this work started from, and building the generic version
confirmed it rather than changed it.

## Known defects

See `ADVERSARIAL.md`. Eight defects were found and fixed; two assurance gaps
remain open. The fixed defects changed output on P-384 and P-521, so signatures
produced by earlier builds of those backends are incompatible.

## Dependency versions

The workspace does not carry one version of every dependency, and that is
deliberate rather than accidental.

| Package | `elliptic-curve` | `sha3` |
|---|---|---|
| root (`pqmusig2-analysis`) | 0.14.3 | not used |
| `vendor/secp`, `vendor/musig2` | 0.13.8 | 0.10.9 |

The forked crates are pinned to 0.13 because that is the line `p521` 0.13.3
belongs to. The 0.14 line of `p521` requires `elliptic-curve` 0.14, and `secp`'s
abstraction is built around 0.13's trait surface. Moving the fork to 0.14 would
mean reconciling `k256`, `p384` and `p521` under one version and re-checking the
`CurveBackend` alias against a changed trait surface.

The root analysis crate moved to 0.14 independently, which surfaced two
breaking changes worth recording:

**SHAKE left the `sha3` crate.** In 0.12.0, `Shake`, `Shake128` and `Shake256`
moved to a separate `shake` crate — RustCrypto/hashes#869, merged 2026-05-15. The
type aliases and the `ExtendableOutput` surface are unchanged, so only the import
path moved. `vendor/musig2` is unaffected because it stays on `sha3` 0.10, where
SHAKE is still present.

**`generic-array` was replaced by the `array` crate.** `elliptic_curve::
generic_array` no longer exists. The code that needed it wanted a compressed
point size, which 0.14 already exposes as `sec1::CompressedPoint<C>` — so the fix
was to use the alias rather than to name the array type. The `ModulusSize` bound
is still required on both functions that compute a compressed size.

## Upstream status

`conduition/musig2` 0.1.1 was the most recent release at the time of this work.
This fork has not been tested against any later version, and no attempt has been
made to track upstream.