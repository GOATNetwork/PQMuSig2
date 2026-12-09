# Adversarial record

Every defect found in this fork, how it was found, what it does and does not
enable, and its status. Written to be published alongside the code.

The purpose is not to make the fork look careful. It is so that anyone who
builds on it knows exactly what they are inheriting, including the things that
are still broken.

Severity is stated in terms of **what an attacker gains**, not in terms of how
ugly the code is. A defect that breaks interoperability is not a security hole,
and calling it one trains readers to ignore the record. A defect that narrows a
nonce range is.

---

## Summary

| # | Defect | Class | Exploitable? | Status |
|---|---|---|---|---|
| 1 | `hash_pubkeys` hardcoded to SHA-256 | conformance | no | **fixed** |
| 2 | nonce length prefixes hardcoded 33/32 | conformance | no | **fixed** |
| 3 | `hasher_for_order` is a binary switch | conformance | no | **fixed** |
| 4 | taproot tweak exposed on wide curves | API hazard | no | **fixed** |
| 5 | hardcoded widths in wire serialization | correctness | no | **fixed** |
| 6 | P-521 points serialized uncompressed | correctness | no | **fixed** |
| 7 | P-521 reduction not constant-time-audited | assurance | unknown | open |
| 8 | No adversarial testing beyond happy path | assurance | unknown | open |
| 9 | `Scalar::reduce_from` panics on wide curves | correctness | panic on a chosen input | **fixed** |
| 10 | `sufficient_for` ignored a fixed hasher's width | API hazard | no | **fixed** |

None of 1–6, 9 or 10 is a key-recovery or nonce-leak defect. That is a claim, not a
hope, and each entry below states the reasoning.

Defects 5 and 6 were found *after* the first draft of this record, by writing
tests rather than by reading code. That is worth stating plainly: the record
was not complete when written, and the gaps were in the same defect class as
the ones already recorded.

Defects 9 and 10 were found in a review on 2026-12-09, along with a regression
in the fix for defect 4. The record was incomplete a second time.

---

## 1. `hash_pubkeys` is hardcoded to SHA-256

**Location** `vendor/musig2/src/key_agg.rs:494`

Code snippets throughout this document show the defective code as found, not the
current state. Each entry ends with its status. Line numbers refer to the tree
at the time the defect was recorded and have shifted since the fixes.

```rust
fn hash_pubkeys<P: std::borrow::Borrow<Point>>(ordered_pubkeys: &[P]) -> [u8; 32] {
    let mut state = crate::hash::TaggedHashState::new(
        crate::hash::Sha256Hasher,   // <- not hasher_for_order
        crate::hash::tags::KEYAGG_LIST,
        32,
    );
```

Every other protocol hash goes through `hasher_for_order(order_bits())`. This
one does not. On P-384 and P-521 the key-aggregation list hash is 32 bytes
against a 384- or 521-bit order.

**What it does not enable.** The PuTTY failure (CVE-2024-31497) is a *nonce*
drawn from a range narrower than the modulus, which leaks the key across
sessions. This is not that. The list hash feeds the key-aggregation coefficient:

```
coeff = Reduce_n( H_wide( H_256(pk_list) || pk ) )
```

The outer hash is wide (`widths::HASH`, correct). Only the inner list binding is
32 bytes. Exploiting it requires a SHA-256 collision, which costs 2^128
operations regardless of curve width. The curve being wider does not weaken
SHA-256.

**What it does break.** Domain separation. On secp256k1 this hash is exactly as
wide as the modulus and the construction is coherent. On P-384/P-521 a 32-byte
digest is doing a job it was never sized for, and the scheme is no longer
BIP-327-shaped in a way that can be stated precisely. Two implementations of
"musig2 on P-521" would disagree here.

**Status** fixed. `hash_pubkeys` now returns `Vec<u8>` at `widths::HASH` and
routes through `hasher_for_order`. Every aggregate key on P-384 and P-521
changes as a result; secp256k1 is unchanged.

---

## 2. Nonce length prefixes are hardcoded

**Location** `vendor/musig2/src/nonces.rs:377,385`

```rust
Some(pubkey) => {
    nonce_input.extend_from_slice(&[33]); // individual pubkey len
    nonce_input.extend_from_slice(&pubkey.serialize());
}
...
Some(aggregated_pubkey) => {
    nonce_input.extend_from_slice(&[32]); // aggregated pubkey len
    nonce_input.extend_from_slice(&aggregated_pubkey.serialize_xonly());
}
```

`Point::serialize` returns `[u8; 33]` on secp256k1, `[u8; 49]` on P-384 and
`[u8; 133]` on P-521. The prefix claims 33 bytes follow when 49 or 133 do.

**How it was found.** Reading the code for the party-count tests. The nonce
still varies correctly with the pubkey, so no test caught it: a test asserting
"distinct pubkeys give distinct nonces" passes, because the point bytes are
hashed regardless of what the length byte says.

**What it does not enable.** The prefix is part of the hashed input. A wrong
length does not create a collision — two distinct pubkey values still produce
two distinct digests. There is no ambiguity an attacker can exploit, because
the encoding is never parsed back; it is only hashed.

**What it does break.** Self-description. The nonce binding is no longer
BIP-327-shaped. Anyone implementing the same scheme from the specification would
encode different bytes and derive different nonces.

**Status** fixed. Both prefixes now derive from the serialized length. Nonce
derivation on P-384 and P-521 changes; secp256k1 is unchanged, because its
point widths already matched the constants.

---

## 3. `hasher_for_order` is a binary switch

**Location** `vendor/musig2/src/hash.rs:178`

```rust
pub fn hasher_for_order(order_bits: usize) -> BoxedHasher {
    if order_bits <= 256 {
        Box::new(Sha256Hasher)
    } else {
        Box::new(Shake256Hasher)
    }
}
```

**This is not a weakness.** P-384 gets SHAKE256 at 48 bytes, which is *wider*
than SHA-384's 384 bits. P-521 gets 66 bytes against a 521-bit order. Both
cover the modulus. The PuTTY condition — a digest narrower than the order — is
never reached on any backend in this fork.

**What it is.** A conformance gap. FIPS 186-5 and RFC 7518 name SHA-384 as the
pairing for P-384, and it is an exact fit. The fork opts out of the approved
pairing for no reason, because the selection function has two branches and
neither is SHA-384.

It is recorded here because a reader comparing this fork against a FIPS-mode
implementation will find a difference, and deserves to know it was a choice
rather than an oversight discovered later.

**Status** fixed. `Sha384Hasher` and `Sha512Hasher` added; `hasher_for_order`
now prefers the narrowest approved SHA-2 hash that covers the order and falls
back to SHAKE256 only when no fixed-output hash reaches. P-384 selects SHA-384;
P-521 still selects SHAKE256, because SHA-512 at 64 bytes would leave the top
9 bits unreachable.

`p384_selects_sha384` replaced `p384_selects_shake256`, and
`sha512_is_never_selected_for_p521` pins the CVE-2024-31497 boundary.

---

## 4. The taproot tweak is exposed on wide curves

**Location** `vendor/musig2/src/key_agg.rs:305,331`

`with_taproot_tweak` and `with_unspendable_taproot_tweak` are ungated. They are
available under `p384` and `p521`, where they are meaningless: BIP-341 taproot
spend paths are defined over secp256k1 only.

**What it enables.** Nothing cryptographically. Calling it on P-521 produces a
tweaked key that no Bitcoin consensus rule will recognise.

**What it is.** An API hazard. A caller who ported secp256k1 code to P-521 gets
a compile success and a semantically void result. The failure is silent.

**Status** fixed, then corrected. The first fix gated both on
`#[cfg(feature = "secp256k1")]`, which names a backend rather than the curve. It
removed them from the `k256` backend, which is also secp256k1, and the `k256`
build's own unit tests stopped compiling. They are now gated on
`not(any(feature = "p384", feature = "p521"))`: both secp256k1 backends keep
them, and a port to a wide curve fails to compile rather than succeeding into a
void tweak.

---

## 5. Hardcoded widths in wire serialization

**Location** `vendor/musig2/src/nonces.rs` and `src/signature.rs`

A class, not a single site. Four separate places hardcoded secp256k1's widths
in the encode/decode paths:

| Site | Was | Should be |
|---|---|---|
| `SecNonce::to_bytes` | offsets `..32` / `32..` | `SEC_NONCE_SIZE / 2` |
| `SecNonce::from_bytes` | lengths `64`, `97` | derived |
| `AggNonce::to_bytes` | offset `33` | `PUB_NONCE_SIZE / 2` |
| `AdaptorSignature` | `[u8; 65]`, offset `33` | `SCALAR + 1 + SCALAR` |

`SecNonce::to_bytes` panicked on P-384 with:

```
copy_from_slice: source slice length (48) does not match destination (32)
```

**How it was found.** Not by reading code. A scratch program printed a nonce and
panicked inside `PubNonce::to_bytes`. That led to `tests/wire_roundtrip.rs`,
which round-trips every fixed-length wire type and sweeps the rest.

**Why nothing caught it earlier.** The protocol never serializes these types
within a process — `PubNonce` and friends are passed by value — so the paths
were simply unexercised. They are only needed at a network boundary, and this
fork has no network boundary.

**What it does not enable.** Nothing. A panic is not a vulnerability; it is a
loud failure. The dangerous variant of this defect is one that silently produces
wrong output rather than panicking, and these all panicked.

**Status** fixed. `tests/wire_roundtrip.rs` now asserts the invariant
`serialize().len() == 1 + SCALAR` for points, and round-trips every type.

---

## 6. P-521 points serialized uncompressed

**Location** `vendor/secp/src/points.rs`

`Point::serialize` returned `[u8; 133]` on P-521, the crate's uncompressed
default. Every other backend returns a compressed point: secp256k1 gives 33 =
1 + 32, P-384 gives 49 = 1 + 48.

That broke the invariant `serialize().len() == 1 + SCALAR`, which
`PUB_NONCE_SIZE = 2 * (1 + SCALAR)` depends on. The consequence was the
`PubNonce::to_bytes` panic in defect 5.

**The connection to the corrected claim.** This fork previously asserted that
P-521 "has no point compression" and used that to justify the 133-byte form.
The claim was wrong — p = 2^521 - 1 is 3 mod 4, so compression works — and the
wrong claim had a real cost: it rationalised a serialization width that broke
the codebase's own invariant.

A false belief about a curve is not a harmless error. It propagated into a
design decision, and the design decision broke something.

**Status** fixed. P-521 now serializes compressed at 67 bytes.
`point_serialization_is_compressed_67_bytes` asserts both the width and that
the first byte is a SEC1 compressed marker.

---

## 7. P-384 and P-521 reduction is not constant-time audited

**Location** `vendor/secp/src/scalars.rs`, the `reduce_from_p384` and
`reduce_from_p521` paths.

The original `secp` crate hand-rolls a constant-time reduction circuit. This
fork defers to `elliptic-curve`'s `Reduce` instead, because porting the circuit
was out of scope.

**What is known.** The `p521` crate's own documentation states:

> The elliptic curve arithmetic contained in this crate has never been
> independently audited! ... it has not been thoroughly assessed to ensure that
> generated assembly is constant time on common CPU architectures.

That caveat is RustCrypto's, and it applies to every curve crate. It is
reproduced here because this fork's *reduction* path adds a second layer on top
of it.

**What is not known.** Whether the generated code is constant-time. No unit
test can determine this; it requires measurement or audit.

`Scalar::reduce_from` on these curves now goes through `crypto-bigint`'s
`rem` (defect 9), which that crate documents as constant-time in the dividend
for a fixed modulus. The same caveat applies to it.

**Status** open. Unresolved, and not resolvable by testing.

---

## 8. Testing is happy-path only

The fork tests correctness, not adversarial behaviour. What exists:

- full protocol sessions at 2, 3, 5, 7, 11, 13, 17, 21 parties on four curves
- wrong message and wrong key rejected
- aggregate key depends on party set and party order
- hash selection covers the backend order
- the P-521 order constant pinned against its hex

What does not exist:

- **nonce reuse**, which is the classic MuSig2 key-recovery attack
- **rogue-key attacks**, where a signer chooses a key to cancel another's
  coefficient
- **invalid-curve and point-compression attacks** on the decompression paths
- **fault and side-channel** analysis
- **fuzzing** of the decode paths

The absence is recorded rather than excused. A fork that has not been tested
against these says nothing about whether it is vulnerable, and publishing it
without saying so would misrepresent the risk.

---

## 9. `Scalar::reduce_from` panics on the wide curves

**Location** `vendor/secp/src/scalars.rs`, `Scalar::reduce_from` under `p384`
and `p521`

The documented contract, inherited from upstream, is `(z mod (n-1)) + 1`: a
non-zero scalar for every input. The secp256k1 path does that. The P-384 and
P-521 paths computed `(z mod n) + 1` and unwrapped it, which is zero whenever
`z mod n = n-1`, so the call panicked on that input class. `n-1` itself is one
such input on both curves, and on P-521 so is `2n-1`, since a 66-byte input
reaches past `2n`.

**How it was found.** In review, by reading the wide-curve branches against the
secp256k1 one, then confirmed by feeding `n-1` to the P-521 build.

**What it enables.** Nothing in the protocol: `musig2` calls
`MaybeScalar::reduce_from`, never `Scalar::reduce_from`. A direct caller of
`secp` that passes attacker-chosen bytes can be made to panic. A random input
hits the bad class with probability about `1/n`.

**Status** fixed. Both paths now compute `z mod (n-1)` with `crypto-bigint`'s
`rem` and add one. `reduce_from_matches_exact_vectors`, in `p384_tests` and
`p521_tests`, pins `MaybeScalar::reduce_from` and `Scalar::reduce_from` against
values computed independently: `0`, `1`, `n-2`, `n-1`, `n`, `n+1` and the
all-ones input on both curves, plus `2n+1` and `127n+3` on P-521, which check
that the 528-bit input is reduced fully.

---

## 10. `sufficient_for` ignored a fixed-output hasher's width

**Location** `vendor/musig2/src/hash.rs`, the default `Hasher::sufficient_for`

The check compared the requested width against the order and nothing else, so
`Sha256Hasher.sufficient_for(521, 66)` returned `true` although SHA-256 cannot
produce 66 bytes. The check meant to catch the PuTTY pairing at the type level
accepted it whenever the caller asked for enough bytes.

**What it enables.** Nothing at present. `hasher_for_order` never pairs a fixed
hash with an order wider than its output, and the fixed hashers assert on an
oversized request. The hazard was a caller trusting `sufficient_for` to vet a
hasher of its own choosing.

**Status** fixed. A fixed-output hasher is now sufficient only when `out_len` is
within its width. `sufficiency_table` asserts that SHA-256 and SHA-512 are
refused for a 521-bit order at 66 bytes.

---

## Test-vector provenance, and a coverage gap

`vendor/musig2/src/test_vectors/` holds eight files that the vector-driven tests
read via `include_bytes!`. Their provenance is worth stating, because it is not
what the directory name suggests.

**Upstream musig2 0.1.1 ships no test vectors.** The published crate contains no
`test_vectors/` directory. The correct vectors are at the `v0.1.1` git tag, which
is a documented trap: anyone fetching the crate rather than the tag gets nothing.

The vectors in use here come from a Python reference harness written during the
original investigation. They are not upstream's.

**Three of the eight are smaller than the harness produced.** For
`key_agg_vectors.json`, the vendor copy has 7 pubkeys and 4 valid cases against
the harness's 8 and 5; `sig_agg_vectors.json` and `tweak_vectors.json` differ
similarly. Which set is correct is not established.

All vector tests pass against the vendor copy on secp256k1, including the BIP-340
CSV, so the fork is self-consistent. But self-consistency against a vector set of
uncertain provenance is weaker than it looks: if a vector is wrong, a test
asserting it will pass and prove nothing.

The honest statement is that the fork's vector coverage is narrower than it could
be and its provenance is not upstream's. Neither fact was recorded until now.

## What was found and fixed during development

Recorded because the pattern matters more than the incidents.

**A transcribed constant was wrong.** The P-521 group order was written into
`secp` off by one byte throughout, because a leading `01` was read as padding.
Caught by a test that pins the constant against its hex. Now
`p521_tests::the_order_constant_matches_its_hex`.

**A library flag was read as a mathematical fact.** This fork claimed P-521
"has no point compression" in eight places, on the strength of the `p521`
crate's `PointCompression = false`. That flag controls which form
`EncodedPoint` emits. The curve's field prime is 2^521 - 1, which is 3 mod 4,
so SEC1 compression works — a 67-byte encoding against 133. Verified by
round-tripping the generator through a hand-built compressed encoding. Now
`p521_tests::p521_supports_point_compression`.

**A crate was declared not to exist.** Three documents stated that no RustCrypto
crate exposes secp521r1 with the `elliptic-curve` trait surface. The `p521`
crate has existed since 2018. The real obstacle was version skew, which is a
different and much smaller problem.

The lesson common to all three: an assertion was written down, repeated across
documents, and treated as established. Each was wrong, and each was wrong in
the same way — a claim survived because nothing checked it against a source.

---

## Recommendations before anyone builds on this

1. **Do not use the P-384 or P-521 backends for anything with value at risk.**
   They are measurement devices. The secp256k1 path is byte-identical to
   BIP-327 and is the only one with a claim to production readiness.

2. ~~**Fix defects 1, 2 and 4 before any release.**~~ Done, together, as they
   had to be: all three change behaviour on the wide curves.

3. ~~**Decide defect 3 deliberately.**~~ Done: P-384 selects SHA-384, the
   approved pairing.

4. **Treat defect 8 as the gating item.** Until nonce-reuse and rogue-key
   behaviour is tested, no conclusion about safety is available.

5. **Do not publish a version number.** This is a working fork with known
   open defects. A release implies a stability claim the code does not support.

---

## What the fixes changed

Defects 1, 2, 3, 5 and 6 change output or behaviour on P-384 and P-521. Any
signature produced by an earlier build of those backends is incompatible.
Defect 9 changes `Scalar::reduce_from` on those curves for inputs at or above
`n-1`; `musig2` does not call it, so signatures are unaffected.

secp256k1 is unchanged throughout, which is the property that matters most: the
BIP-327 compatibility test still passes, and
`secp256k1_selects_sha256_and_stays_byte_compatible` asserts the tagged digest
matches the BIP-340 construction byte for byte.

```
secp256k1   lib 35   wire 5   bip327 5   parties 11   hash 5
P-384       lib 20   wire 5   hash 5     fixver 4     e2e 5   protocol 6
P-521       lib 20   wire 5   hash 5     fixver 4     e2e 6   protocol 4   parties 11
```

## The pattern, restated

Defects 1 through 6 are all the same mistake: a width or a hash stated as a
literal where it should have been derived.

That is not a coincidence. The original crate was written for one curve, so
every constant was correct, and correctness by accident is indistinguishable
from correctness by construction until the curve changes. The fix in each case
is the same — derive it — and the tests added here assert the derived value
rather than the literal.

Two of the six were found by writing tests, and two more by correcting a false
belief. Reading the code found the other two. A record built only from reading
would have missed half of them.
