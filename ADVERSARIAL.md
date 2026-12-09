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
| 11 | secret nonce not bound to the signer's key | protocol | forgery, under conditions | **fixed** |
| 12 | nonce generation encoded absent inputs differently | conformance | no | **fixed** |
| 13 | zero `secp256k1::Scalar` panicked on conversion | correctness | panic on a chosen input | **fixed** |
| 14 | zero tweaks refused | conformance | no | **fixed** |
| 15 | empty key set panicked | correctness | panic on a caller's input | **fixed** |
| 16 | adaptor point not bound into the nonce coefficient | protocol | forgery, if the adaptor point is chosen late | open |
| 17 | RFC 6979 signing panicked on wide curves | correctness | no | **fixed** |
| 18 | `secp` formatting and encodings fixed at secp256k1 widths | correctness | no | **fixed** |

None of 1–6, 9, 10, 12–15, 17 or 18 is a key-recovery or nonce-leak defect. That is a
claim, not a hope, and each entry below states the reasoning. Defects 11 and 16
are forgery-class under the conditions their entries state.

Defects 5 and 6 were found *after* the first draft of this record, by writing
tests rather than by reading code. That is worth stating plainly: the record
was not complete when written, and the gaps were in the same defect class as
the ones already recorded.

Defects 9 and 10 were found in a review on 2026-12-09, along with a regression
in the fix for defect 4. The record was incomplete a second time.

Defects 11 to 16 were found the same day by checking the fork against every
published MuSig2 bug and the official BIP-327 test vectors. Upstream had fixed
11 to 14 after the 0.1.1 release this fork is based on; 15 and 16 are present
upstream too.

Defect 17 was found the same day, while moving the hash call sites onto the
ciphersuites.

Defect 18 was found the same day, when a test that formats a public key with
`{:?}` panicked on P-384.

---

## 1. `hash_pubkeys` is hardcoded to SHA-256

**Location** `musig2/src/key_agg.rs:494`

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

**Location** `musig2/src/nonces.rs:377,385`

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

**Location** `musig2/src/hash.rs:178`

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

**Superseded** on 2026-12-09. The protocol no longer selects through
`hasher_for_order`; every protocol hash goes through the per-curve ciphersuites
in `docs/CIPHERSUITES.md`. P-384 still hashes with SHA-384, now as RFC 9380
`expand_message_xmd`, and P-521 with SHAKE256 as `expand_message_xof`. Under
RFC 9380 the 64-byte argument against SHA-512 no longer applies, because the
expander reaches any length; the P-521 choice is recorded there as a choice.

---

## 4. The taproot tweak is exposed on wide curves

**Location** `musig2/src/key_agg.rs:305,331`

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

**Location** `musig2/src/nonces.rs` and `src/signature.rs`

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

**Location** `secp/src/backend/p521.rs`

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

**Location** `secp/src/backend/p384.rs` and `p521.rs`, the
`reduce_from_p384` and `reduce_from_p521` paths.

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

**Location** `secp/src/backend/p384.rs` and `p521.rs`, `Scalar::reduce_from`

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

**Location** `musig2/src/hash.rs`, the default `Hasher::sufficient_for`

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

## 11. A secret nonce was not bound to the signer's key

**Location** `musig2/src/nonces.rs`, `src/signing.rs`, `src/rounds.rs`

`SecNonce` held only `k1` and `k2`. `SecNonce::from_bytes` accepted BIP-327's
97-byte form but dropped the public key in it, the builder treated the key as
optional, and `sign_partial` signed with whatever secret key it was given.
`FirstRound` derived the nonce for the key at `signer_index`, but `finalize`
accepted any key in the set.

**What it enables.** This is the vulnerability BIP-327 1.0.0-rc.2 closed in
October 2022 (Seurin, Ruffing, Jin and Nick). A signer can be forged against,
including under its untweaked key, if it signs with tweaked individual keys
whose tweaks the attacker knows, its key appears more than once in a key set
with different tweaks, and it signs concurrently. The attacker picks the tweak
per session after seeing the nonces, using Wagner's algorithm.

**How it was found.** By running the official BIP-327 vectors: the fork signed
on `sign_error_test_cases` 7 and 10, a secnonce generated for another signer's
key and for the negation of the signer's own.

**Status** fixed, ported from upstream musig2 0.1.2 (`d2870d2f`). The secnonce
carries the signer's public key, 97 bytes on secp256k1, 145 on P-384 and 199 on
P-521. Building one requires a key (`SecNonceBuilder::from_pubkey`,
`from_seckey`), `sign_partial` returns `SigningError::SecNoncePubkeyMismatch` on
a mismatch, and `FirstRound::new` rejects spices whose secret key is not the
signer's.

---

## 12. Nonce generation encoded absent inputs differently from BIP-327

**Location** `musig2/src/nonces.rs`, `SecNonceBuilder::build`

With no secret key, the builder still hashed the seed, as `0 XOR H_aux(rand')`;
BIP-327 uses `rand'` directly. With no extra input, it left out the 4-byte
length; BIP-327 always writes it.

**What it enables.** Nothing. The nonce is still derived from fresh randomness.
It made nonces differ from other BIP-327 implementations, and official
`nonce_gen` case 3 fail.

**Status** fixed, ported from upstream musig2 0.1.2.

---

## 13. A zero `secp256k1::Scalar` panicked on conversion

**Location** `secp/src/scalars.rs`, secp256k1 backend

`From<secp256k1::Scalar> for Scalar` unwrapped. Every `impl Into<Scalar>`
parameter in `musig2` accepts that type, so passing `secp256k1::Scalar::ZERO`
panicked.

**What it enables.** A panic on a chosen input.

**Status** fixed, ported from upstream secp 0.7.0 (`84a9c4c1`). `Scalar` takes it
by `TryFrom`; `MaybeScalar` maps zero to `Zero`.

---

## 14. Zero tweaks were refused

**Location** `musig2/src/key_agg.rs`, the tweak methods

The tweak methods took a non-zero `Scalar`. BIP-327 allows `0 <= t < n`, and an
x-only zero tweak is not a no-op: it negates an aggregate key with odd Y.

**What it enables.** Nothing; a conformance gap.

**Status** fixed, ported from upstream musig2 0.4.1 (PR #16). The tweak methods
take `MaybeScalar`.

---

## 15. An empty key set panicked

**Location** `musig2/src/key_agg.rs`, `KeyAggContext::new`

The constructor asserted that the key set was not empty.

**What it enables.** A panic on a caller's input.

**Status** fixed. It returns `KeyAggError`. Upstream still panics.

---

## 16. The adaptor point is not bound into the nonce coefficient

**Location** `musig2/src/signing.rs`, `sign_partial_adaptor` and
`verify_partial_adaptor`

The nonce coefficient is `b = H(R1 || R2 || Q || m)`. The adaptor point `T` only
enters the challenge, through `R + T`. libsecp256k1-zkp adds `T` to `R1` before
computing `b`.

**What it enables.** If `T` can be chosen after the public nonces are exchanged,
an attacker can grind `T` across concurrent sessions, the way a Wagner-style
attack grinds the message
([scriptless-scripts#23](https://github.com/BlockstreamResearch/scriptless-scripts/issues/23)).
If `T` is fixed before the nonce exchange, nothing.

**Status** open. Upstream musig2 has the same construction at every version, and
it has not been reported there. Binding `T` into `b` would change every adaptor
signature this crate produces and make them match libsecp256k1-zkp's; that is a
protocol decision and is not made here. Until then, fix `T` before exchanging
nonces.

---

## 17. RFC 6979 signing panicked on the wide curves

**Location** `musig2/src/deterministic.rs`, `derive_nonce_rfc6979`

The `deterministic` module derives a single-signer nonce with RFC 6979 over
HMAC-SHA-256, in fixed 32-byte buffers, and copies the secret key into a
32-byte slot. On P-384 and P-521 the key is 48 or 66 bytes, so
`deterministic::sign_solo` and `deterministic::adaptor::sign_solo` panicked on
every call:

```
copy_from_slice: source slice length (48) does not match destination slice length (32)
```

The module's own tests were gated off the wide curves, so nothing ran it there.
Confirmed on both curves with a probe test.

**What it enables.** A panic, on every call, whatever the input. No signature
was ever produced, so no nonce was narrowed. Widening the copy alone would not
have been a fix: a 32-byte HMAC-SHA-256 output reduced mod a 384- or 521-bit
order is the PuTTY condition.

**Status** fixed by gating. The module exists only on the secp256k1 curve,
`not(any(feature = "p384", feature = "p521"))`, as the taproot tweak does. A
port to a wide curve fails to compile rather than panicking at run time. A
wide-curve RFC 6979 would need the curve's own hash and a `qlen`-wide
`bits2octets`, and is not attempted.

---

## 18. `secp` formatting and encodings fixed at secp256k1 widths

**Location** `secp/src/points.rs`, `secp/src/scalars.rs`, `secp/src/serde.rs`

Defect 5 again, one crate down. Its fix derived the widths in `musig2`'s wire
types and left `secp`'s own encoding surface at secp256k1's: 32-byte scalars,
33- and 65-byte points, and their 64-, 66- and 130-character hex forms.

| Site | Was | Now |
|---|---|---|
| `Scalar` hex | 64-character buffer | `2 * SCALAR_BYTES` |
| `Point` hex, `Display`, `Debug` | 66- and 130-character buffers | `2 * COMPRESSED_POINT_BYTES`, `2 * UNCOMPRESSED_POINT_BYTES` |
| `Point::serialize_uncompressed` | `[u8; 65]` | `[u8; UNCOMPRESSED_POINT_BYTES]` |
| `Point::from_hex` | 65-byte buffer | `UNCOMPRESSED_POINT_BYTES` |
| zero scalar, infinity as hex | 64, 66 and 130 zeros | the backend's widths |
| zero and infinity detection in byte decoding | 32, 33 and 65 bytes | the backend's widths |
| array conversions | `[u8; 32]`, `[u8; 33]`, `[u8; 65]` | the backend's widths |
| serde | 32- and 65-byte buffers | the backend's widths |
| `k256::EncodedPoint::from(MaybePoint)` | dropped the tag byte | the uncompressed point, or the SEC1 identity |

A probe against the unfixed crates:

```
                                          P-384     P-521
format!("{:x}", scalar)                   panic     panic
format!("{:?}", point), point.to_string() panic     panic
point.serialize_uncompressed()            panic     panic
Point::from_hex(compressed hex)           ok        fails
MaybeScalar::Zero, written then read      fails     fails
MaybePoint::Infinity, written then read   fails     fails
AggNonce with an infinity, decoded        fails     fails
format!("{:?}", agg_nonce)                panic     panic
```

The `EncodedPoint` row is older than the fork. Upstream secp 0.7.0
builds the `EncodedPoint` from the uncompressed encoding with its tag byte cut
off, which no SEC1 parser accepts, so the conversion panicked on k256 as well,
for every point including infinity.

**Why nothing caught it.** `secp`'s own test modules use secp256k1 vectors and
are gated off the wide curves. `p384_tests` and `p521_tests` check `serialize`
widths but never format a point or a scalar. `tests/wire_roundtrip.rs`
round-trips `PubNonce` and `SecNonce` but not `AggNonce`, the one nonce type
that can hold infinity.

**What it enables.** Nothing an attacker can use. On P-384 and P-521,
printing a point, a public key for instance, with `{}` or `{:?}` panicked, as
did `{:?}` on anything holding one: nonces, and lifted and adaptor signatures.
Printing a scalar in hex panicked too. An `AggNonce` or `AdaptorSignature`
holding infinity could be encoded but not decoded. A dishonest signer can force
an aggregate nonce to infinity by choosing its nonce last. BIP-327 lets such a
session go on to partial signatures so the cheater is identified; here it
aborted at decoding instead. Any signer can abort a session by not answering,
so this gives a cheater nothing new. The zero and infinity hex strings were the
only silent outputs: wrong width, and refused on reading.

**Status** fixed. Two backend constants join `SCALAR_BYTES`:
`COMPRESSED_POINT_BYTES` and `UNCOMPRESSED_POINT_BYTES`, and every site above
takes its width from them. On secp256k1 every type and encoding is unchanged,
apart from the `EncodedPoint` conversion, which panicked before. On the wide
curves the array conversions now take the curve's widths; at secp256k1's
widths they never succeeded there. `secp/src/width_tests.rs` and the
`width_tests` modules in `musig2`'s `nonces` and `signature` run on all four
backends, without vectors. The `musig2` ones fail on P-384 and P-521 against
the unfixed `secp`.

---

## Test vectors

`musig2/src/test_vectors/` holds the official BIP-327 vectors, from
bitcoin/bips at commit `83b770777a` (BIP-327 1.0.5), and the BIP-340 CSV.
`tests/bip327_vectors.rs` runs every case in them through the public API; the
in-crate tests run a subset. `det_sign_vectors.json` is left out, because the
crate does not implement DeterministicSign.

Until 2026-12-09 the directory held a smaller set from a Python harness written
during the original investigation. It lacked four of the seven nonce-generation
cases and the sign-error cases that catch defect 11, and the in-crate tests
skipped error cases by index. That is why a passing suite showed neither defect
11 nor 12.

P-384 and P-521 have no external vectors to check against, so the fork makes
its own. `suite_p384_vectors.json` and `suite_p521_vectors.json` come from
`musig2/reference/suites.py`, a Python implementation written from
`docs/CIPHERSUITES.md` that shares no code with the crate, and
`tests/suite_vectors.rs` checks the crate against them. Both implementations
have the same author; `docs/CIPHERSUITES.md` states what their agreement does
not show.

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

Defects 11 and 12 change nonce generation and the `SecNonce` encoding on every
curve, secp256k1 included. Signatures are unaffected: nonces are random per
session. A `SecNonce` stored by an earlier build needs the signer's public key
appended before it can be read.

The ciphersuites change every hash output on P-384 and P-521 again: keys,
nonces and signatures from earlier builds of those backends do not verify.
Defect 17 removes `deterministic` from those builds; it never produced a
signature there. Defect 18 changes no signature or wire encoding: on P-384 and
P-521 it changes only paths that panicked, failed, or wrote a zero or infinity
at the wrong width.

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
literal where it should have been derived. Defect 18 is the same mistake in the
crate beneath: the fix for defect 5 stopped at the crate boundary.

That is not a coincidence. The original crate was written for one curve, so
every constant was correct, and correctness by accident is indistinguishable
from correctness by construction until the curve changes. The fix in each case
is the same — derive it — and the tests added here assert the derived value
rather than the literal.

Two of the six were found by writing tests, and two more by correcting a false
belief. Reading the code found the other two. A record built only from reading
would have missed half of them.
