# Abstracting the hash in musig2

What it took to make musig2's hash a parameter rather than a constant, and what
that revealed about the coupling.

## Status

```
vendor/musig2
  cargo test --lib    24 passed, 0 failed
```

16 original tests, unchanged and passing against the official BIP-327 and
BIP-340 vectors, plus 8 new tests for the hash abstraction.

## The coupling, located

102 sites across 8 files reference SHA-256 or `[u8; 32]`. But they reduce to
two patterns:

1. `tagged_hashes.rs` exposes `Lazy<Sha256>` statics, one per protocol tag,
   each pre-seeded with `sha256(tag) || sha256(tag)`.
2. Every call site finalizes to `<[u8; 32]>`.

So the abstraction point is narrow. `src/hash.rs` introduces a `Hasher` trait
with four implementations. Two were added after this document was first written:

- `Sha256Hasher` — the original behaviour, 32-byte output, kept so the
  secp256k1 path stays byte-compatible with BIP-327.
- `Sha384Hasher` — 48-byte output. The FIPS-approved pairing for P-384 and an
  exact fit. Added because `hasher_for_order` originally had two branches and
  neither was this, so P-384 silently skipped the approved hash.
- `Sha512Hasher` — 64-byte output. Covers curves up to 384 bits with room to
  truncate. Never selected for P-521, where it would leave the top 9 bits of a
  521-bit order unreachable.
- `Shake256Hasher` — variable-width output, required for any curve whose order
  exceeds 512 bits.

Plus `hasher_for_order(order_bits)`, which prefers the narrowest fixed-output
hash that covers the order and falls back to SHAKE256, and
`Shake256Hasher::width_for_order`, which derives the width as
`8 * ceil(order_bits / 8)` rather than fixing it.

## The width rule, and where it comes from

| curve | order | SHA-256 leaves unreachable | derived width |
|---|---:|---:|---:|
| secp256k1 | 256 | 0 | 32 |
| P-384 | 384 | 128 bits | 48 |
| P-521 | 521 | 265 bits | 66 |

The derived-width formula is not mine. It is the IETF hedged-ECDSA draft's:
`hlen = 8 * ceil(qlen / 8)`, where `qlen` is the binary length of the base
point's order. For P-521 that is 528 bits.

Worth being precise about the standing of that. FIPS 186-5 section 6.4 and RFC
8692 section 4.1.2 both fix SHAKE256's ECDSA output at **512 bits**. Neither
reaches a 521-bit modulus. So the construction this fork needs exists in an
IETF recommendation, not in a FIPS. See `HASH-RESEARCH.md`.

## Why this is not a drop-in change

The two constructions do not agree, and there is a test named
`the_two_constructions_disagree` asserting it. They share the BIP-340 tag
prefix but differ in the body hash.

That test exists to prevent a silent switch. If they ever agreed, changing
curves would be invisible in the output — which is exactly the wrong property.

The consequence: switching to SHAKE256 changes the challenge, the nonce
coefficient, the key aggregation coefficients and the nonce itself. A wider-curve
musig2 is not musig2 with a parameter changed. It is a different scheme following
the same structure, incompatible with every existing musig2 signature on every
curve.

## What I did not do

**The trait is not wired into the protocol.** `src/hash.rs` compiles and its
tests pass, but `nonces.rs`, `key_agg.rs`, `deterministic.rs` and the rest still
call `tagged_hashes::*` directly. The abstraction exists; nothing uses it yet.

Wiring it in means threading a hasher through every call site, which is where
the 102 sites stop being two patterns and start being 102 edits. That is the
next step, and it is mechanical but large.

**No wider curve is actually signed with.** The P-384 work was in `secp`, not
here. A P-384 musig2 signature does not exist yet.

## A detour worth recording

The published crate excludes its test vectors:

```toml
include = ["/src", "!/src/test_vectors", "*.md"]
```

So `cargo test` on the packaged version cannot compile its own test suite. I
fetched vectors from the BIP repository first, which failed — the BIP schema
uses `rand_` where the crate's struct expects `rand`.

That mismatch is not a bug I introduced. The published 0.1.1 source expects
`rand`; upstream HEAD (v0.4.1) expects `rand_`; the vectors drifted between
them. The correct vectors for this source are the ones at the `v0.1.1` git tag,
which use `rand`. Extracted from there, all 16 original tests pass.

The lesson is narrow but real: a crate that excludes its test vectors ships a
test suite that cannot run, and the version skew between source and vectors is
invisible until something tries.

## Sources

- `HASH-RESEARCH.md` — the NIST/OpenSSL hash analysis
- [FIPS 186-5 section 6.4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf)
- [RFC 8692 section 4.1.2](https://www.rfc-editor.org/info/rfc8692/)
- [draft-irtf-cfrg-det-sigs-with-noise](https://www.ietf.org/archive/id/draft-irtf-cfrg-det-sigs-with-noise-05.html) — the `hlen` formula
- [CVE-2024-31497](https://nvd.nist.gov/vuln/detail/CVE-2024-31497)
- [conduition/musig2](https://github.com/conduition/musig2) — upstream, v0.4.1 at HEAD