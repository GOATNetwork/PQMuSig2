# Threading the hash through musig2's protocol

The mechanical half of the hash abstraction: moving every protocol call site off
the `tagged_hashes` statics and onto the `Hasher` trait.

## Status

```
vendor/musig2
  cargo test --lib                    29 passed, 0 failed
  cargo test --lib --features rand    29 passed, 0 failed
```

16 original tests, unchanged, passing against the official BIP-327 and BIP-340
vectors. 13 new tests for the hash layer.

**No `TAG_HASHER` reference remains in protocol code.** Every call site now goes
through `crate::hash::TaggedHashState`.

## What was wired

Ten sites across four files:

| File | Site | Tag |
|---|---|---|
| `signing.rs` | `compute_challenge_hash_tweak` | `BIP0340/challenge` |
| `bip340.rs` | solo-sign aux | `BIP0340/aux` |
| `bip340.rs` | solo-sign nonce | `BIP0340/nonce` |
| `bip340.rs` | batch verifier RNG seed | `BIP0340/batch` |
| `key_agg.rs` | `hash_pubkeys` | `KeyAgg list` |
| `key_agg.rs` | aggregation coefficient | `KeyAgg coefficient` |
| `key_agg.rs` | Taproot tweak | `TapTweak` |
| `nonces.rs` | nonce seed derivation | `MuSig/aux` |
| `nonces.rs` | nonce generation | `MuSig/nonce` |
| `nonces.rs` | nonce coefficient | `MuSig/noncecoef` |

Each became a `TaggedHashState::new(Sha256Hasher, tags::TAG, 32)` with the
original chained updates replayed as `update()` calls.

## The property that matters

The SHA-256 path is **byte-identical** to the original. A test named
`sha256_state_matches_the_original_static` asserts it directly, against
`tagged_hashes::MUSIG_NONCE_TAG_HASHER`. Another,
`every_tag_string_is_what_the_original_used`, confirms all ten tag strings
reproduce the precomputed digest constants.

That is why the 16 original tests still pass. The BIP-340 signature test and the
nonce generation test both exercise real vector output, so a byte-level drift
would fail them.

## Why buffering instead of streaming

The original leans on `Sha256`'s internal state to avoid rehashing the tag prefix
on every update. `TaggedHashState` buffers the message instead and digests once
at the end.

That costs a copy per update. It buys two things: the state is generic over any
`Hasher`, including one with a variable output width, and it stays object-safe.
For the volumes involved — a few dozen bytes per signature — the difference is
not measurable.

A test, `incremental_matches_one_shot`, confirms feeding a message in parts
equals feeding it whole.

## Update: the selection is no longer hardcoded

A later pass wired the hasher selection to the active backend. Every site now
calls `hasher_for_order(widths::order_bits())` and derives its width from
`widths::HASH`.

At the time of that pass, P-384 selected SHAKE256 at 48 bytes, because
`hasher_for_order` had two branches and neither was SHA-384. **That is no longer
the case.** A later fix added `Sha384Hasher` and `Sha512Hasher`, and selection
now prefers the narrowest approved SHA-2 hash that covers the order:

| order | selects | width |
|---|---|---:|
| 256 | SHA-256 | 32 |
| 384 | SHA-384 | 48 |
| 521 | SHAKE256 | 66 |

P-384 uses the FIPS-approved pairing. P-521 still uses SHAKE256, because SHA-512
at 64 bytes would leave the top 9 bits of a 521-bit order unreachable —
CVE-2024-31497 — and `sha512_is_never_selected_for_p521` pins that boundary.

The statement below described the state at the time of the threading pass and is
kept for the record.

## What this did not do, at the time

**It did not make musig2 work on a wider curve.** Every wired site passed
`Sha256Hasher` and width 32 explicitly. The abstraction was in place; the
selection was still hardcoded to secp256k1.

Switching a site to `Shake256Hasher` at width 48 or 66 changes that site's
output, and therefore the challenge, the nonce and the aggregate. There is a
test, `the_two_constructions_disagree`, asserting the two hashers produce
different bytes — deliberately, so a switch cannot be silent.

So the next step is not "change 32 to 48." It is "decide what the new scheme
is," because every hash in the protocol moves at once.

**The width is not derived from a curve anywhere yet.** `hasher_for_order` and
`Shake256Hasher::width_for_order` exist and are tested, but no protocol code
calls them. The hash layer does not know about curves, and keeping it that way
is deliberate: the coupling belongs in the protocol layer, where the curve is
known.

## The tag-digest constants

`tagged_hashes.rs` still exists, with its `Lazy<Sha256>` statics and precomputed
`[u8; 32]` digests. Nothing in the protocol uses them now; the tests do, to
verify the tag strings are faithful.

They could be deleted, but keeping them costs nothing and preserves a reference
implementation of the original construction. The digest constants are now
`pub(crate)` rather than private, which is the only change made to that file.

## Sources

- `HASH-ABSTRACTION.md` — the trait design and why it is not a drop-in change
- `HASH-RESEARCH.md` — the NIST and OpenSSL hash analysis
- [BIP-327](https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki)
- [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki)