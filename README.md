# MuSig2 across curves: verification and audits

Three questions, answered in order:

1. **Does MuSig2's protocol port to a larger curve?** Yes, with width fixes.
   Verified in `musig2.py` / `test.py` / `test_security.py`.
2. **Can the Rust crate BitVM2 uses be retargeted?** No. See
   `RUST-CRATE-AUDIT.md`.
3. **What would BitVM2 actually have to change?** More than the crate. See
   `BITVM2-COUPLING.md` and `BITVM-GC-COMMITTEE.md`.

The Python fork answers (1) only. It says nothing about (2) or (3), because the
real implementation has secp256k1 baked into its types, constants and hash
choices. Reading the vendored crate sources is what settled that.

## Files

| File | What it is |
|---|---|
| `musig2.py` | MuSig2 re-specced for arbitrary prime-order curves |
| `get_params.py` | Extract curve constants from OpenSSL; nothing hand-transcribed |
| `test.py` | Protocol checks: sessions, nonce reuse, tweaks |
| `test_security.py` | Security properties: scalar truncation, nonce entropy, rogue-key |
| `reference.py` | Unmodified BIP-327 reference, used as the control |
| `vectors/` | Official BIP-327 test vectors |
| `RUST-CRATE-AUDIT.md` | Why musig2 0.1.1 cannot be retargeted |
| `BITVM2-COUPLING.md` | The Taproot stop, traced through goat's bridge |
| `BITVM-GC-COMMITTEE.md` | Three more couplings in bitvm-gc's committee path |

## Run

```bash
./get_params.py     # curve constants from OpenSSL -> curve_params.json
./test.py           # protocol checks
./test_security.py  # security properties
```

Requires `gcc` and `libssl-dev`.

## Findings worth carrying forward

**P-521's group order is not its field prime.** The order is a 521-bit prime
distinct from p = 2^521 - 1. The width analysis is unaffected, but any bound
derived from that identity is wrong.

**An unaligned order breaks naive key generation.** P-521's scalar width (66 B)
overshoots its order (521 bits) by 7 bits, so a random draw lands at or above n
**99.2% of the time**. BIP-340's range check, written for secp256k1 where it
never fires, would reject almost every key.

**The binding constraint on BitVM2 is Taproot, not musig2.** The covenant key
is spent through a Taproot witness, and Taproot is secp256k1 by consensus rule.
Switching musig2's hash or widening its scalars unlocks nothing.

**bitvm-gc adds three couplings of its own**: a deterministic 32-byte HKDF nonce
derivation, a `serde_json` nonce format folded into a consensus hash, and BIP-32
key derivation over secp256k1.

## Status

Verification harness and source audits, not a production implementation. Point
arithmetic is deliberately unoptimized. Nothing here is audited cryptographically
beyond the properties the tests check.
# MuSig2 on non-secp256k1 curves: a verification fork

Tests one claim made on [Delving Bitcoin 3338#7](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338)
by roasbeef: that MuSig2 and BIP-32 port to a larger prime-order curve, and
that the only real work is width.

Curves in scope: **secp256k1** (the control), **P-384** (byte-aligned order),
**P-521** (unaligned order). Curve25519 / Ed25519 / X25519 are out of scope —
they are not Weierstrass curves with a prime-order base group in the sense
MuSig2 needs, and they have no BIP-32 derivation or key aggregation to port.

This is a verification harness, not a production implementation. Point
arithmetic is deliberately unoptimized; speed is not the question.

## Run it

```bash
./get_params.py     # extract curve constants from OpenSSL -> curve_params.json
./test.py           # 17 checks
```

Requires `gcc` and `libssl-dev`. No curve constant is transcribed by hand —
see *Why* below.

## Results

```
passed 17, failed 0
```

| Check | secp256k1 | P-384 | P-521 |
|---|---|---|---|
| n·G = O, generator on curve | ok | ok | ok |
| Plain vs rejection bias | ok | ok | ok |
| 5-of-5 session, aggregate verifies as one signature | ok | ok | ok |
| Nonce reuse detected | ok | ok | ok |
| Tweaks compose and verify | ok | ok | ok |

The control also passes: the unmodified BIP-327 reference reproduces every
official vector. If that ever stops, nothing else here means anything.

The decisive check is the last column of the session row. A MuSig2 aggregate
is verified by a **single-signature** Schnorr verifier against an x-only
public key. That is the property that makes MuSig2 worth porting: the output
is an ordinary signature, not a new object.

## Width analysis

Reproducible via `./test.py`, not quoted:

| curve | n bits | scalar B | fixed-width hash sufficient? | SHAKE256 |
|---|---:|---:|---|---|
| secp256k1 | 256 | 32 | SHA-256, SHA-512, SHA3-512 | yes |
| P-384 | 384 | 48 | SHA-512, SHA3-512 | yes |
| P-521 | 521 | 66 | **none** | yes |

P-521 is the only curve here for which no standard fixed-width hash is wide
enough. SHA-512 gives 512 bits for a 521-bit order, leaving the top nine bits
of the nonce range unreachable. That is [CVE-2024-31497](https://nvd.nist.gov/vuln/detail/CVE-2024-31497)
exactly: PuTTY's P-521 ECDSA nonces had those nine bits zero, and roughly 60
signatures recovered the key.

SHAKE256 resolves it for every curve, at one hash instead of three.

## Two findings the suite produced

### 1. P-521's group order is not its field prime

The first attempt at this fork asserted `n = 2^521 - 1`. That is the **field
prime**. The group order is a different 521-bit prime:

```
n = 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
    FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F
    709A5D03BB5C9B8899C47AEBB6FB71E91386409
```

The width analysis is unaffected — n is still 521 bits, so SHA-512 still
leaves nine bits unused and a 66-byte draw is still sufficient. But a
rejection-sampling bound derived from `n = 2^521 - 1` is wrong: with the true
n, `⌊2^528/n⌋ = 128` still, but the rejected count is ~8.4×10⁸⁰ values rather
than 127, giving a plain-reduction bias of ~9.6×10⁻⁸⁰. Still negligible, but
the *reason* was wrong, and a specification built on that reasoning would be
wrong for the wrong reason.

`test_p521_order_is_not_the_field_prime` now pins this.

### 2. An unaligned order breaks naive key generation

This is the finding that was not anticipated. For secp256k1 and P-384 the
order is byte-aligned, so a scalar-width draw is uniform in `[0, 2^width)` with
`width == n`'s bit length, and `P(draw >= n)` is negligible. For P-521 the
order is 521 bits but the scalar width rounds up to 66 bytes = 528 bits,
**overshooting n by 7 bits**:

| curve | n bits | scalar width | slack | P(random draw >= n) |
|---|---:|---:|---:|---:|
| secp256k1 | 256 | 256 | 0 | ~0 |
| P-384 | 384 | 384 | 0 | ~0 |
| P-521 | 521 | 528 | **7** | **0.992** |

A naive `secrets.token_bytes(66)` lands at or above n **99.2% of the time**.
BIP-340's range check, written for secp256k1 where it essentially never fires,
would reject almost every P-521 key.

The fix is to reduce rather than range-check (`gen_secret_key` in `musig2.py`).
Reduction by a 528-bit draw has relative bias `(2^528 mod n)/2^528 ≈ 2^-507`,
which is irrelevant and cheaper than retrying.

So the unaligned order is not merely an encoding annoyance. It changes the
correct key-generation procedure, and it does so in a way that fails loudly
rather than quietly — which is the good case.

## What ports and what does not

**Ports unchanged**, given width fixes:

- Key aggregation and its rogue-key coefficients
- Nonce generation and aggregation (two nonces per signer)
- Partial signing and aggregation
- Tweaking, including X-only tweaks
- Single-signature verification of the aggregate

**Needs a decision, not a fix:**

- Hash choice. SHAKE256 for all curves, or per-curve hashes.
- Key generation. Reduce vs reject-and-retry. P-521 forces the former.
- Scalar encoding on the wire. 521 bits is not a multiple of 8; anything that
  assumes byte-aligned scalars silently truncates. RFC 7518 §3.4 names the trap
  (JOSE's ES512 means P-521 with SHA-512).

## Provenance

Curve constants come from OpenSSL via `get_params.py`, not from transcription.
This is a direct response to the two errors above: a 521-bit constant typed by
hand is precisely the error class under test. The first attempt got P-521's
order wrong and its curve coefficient `b` wrong by truncation, and both were
invisible until an assertion fired.

Generator y-coordinates are lifted from x by `Curve.lift_x`, which assumes
`p ≡ 3 mod 4` — true for all three curves here, and asserted.

## References

- [BIP-327: MuSig2](https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki)
- [BIP-340: Schnorr for secp256k1](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki)
- [Design for a Bitcoin cryptography upgrade](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338)
- [CVE-2024-31497](https://nvd.nist.gov/vuln/detail/CVE-2024-31497) — biased P-521 nonces in PuTTY
- [RFC 9380: Hashing to elliptic curves](https://datatracker.ietf.org/doc/html/rfc9380)

`reference.py` and `vectors/` are the unmodified BIP-327 reference and its
official test vectors, used as the control.