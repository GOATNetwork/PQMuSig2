# PQMuSig2

A fork of [musig2](https://github.com/conduition/musig2) 0.1.1 that runs the
MuSig2 protocol on four curves — secp256k1, P-384 and P-521 — behind one
abstracted hash layer.

**Read [`ADVERSARIAL.md`](ADVERSARIAL.md) before using it.** Six defects were
found and fixed; two assurance gaps remain open. The secp256k1 path is
byte-identical to BIP-327 and is the only part with a claim to readiness. The
P-384 and P-521 paths are measurement devices that have never met an adversary.

## The fork

```bash
cd vendor/musig2
cargo test --lib                                        # secp256k1, BIP-327 compatible
cargo test --no-default-features --features p521,rand --test p521_musig2
cargo test --features rand --test party_counts          # 3,5,7,11,13,17,21 parties
cargo bench --no-default-features --features p521,rand --bench protocol
```

The public API is unchanged from musig2 0.1.1. See `PROVENANCE.md` for what
changed internally, and `NOTICE` for attribution.

---

What retargeting MuSig2 to a wider curve actually requires — and what it costs.

A measurement, not a migration path. The question came out of a Bitcoin
post-quantum migration design: can the MuSig2 implementation BitVM2 runs be moved
off secp256k1 onto P-384 or P-521? The audit of that crate
([`docs/notes/RUST-CRATE-AUDIT.md`](docs/notes/RUST-CRATE-AUDIT.md)) concluded no. This repo built the
generic version anyway and measured what dissolved, what did not, and what it
costs in performance.

**Read [`ADVERSARIAL.md`](ADVERSARIAL.md) first.** Six defects were found and
fixed; two assurance gaps remain open. The secp256k1 path is BIP-327 compatible;
the P-384 and P-521 paths are measurement devices and have never been tested
against an adversary.

## The short answer

Most of musig2 0.1.1's secp256k1 coupling is mechanical and dissolves once the
curve is a type parameter. One part does not, and it is the part that matters.

**Dissolves:** wire widths, point serialization, the curve order.

**Does not dissolve:** the hash output width. SHA-256 produces 32 bytes. A
384-bit order needs 48; a 521-bit order needs 66. Switching to SHAKE256 changes
the challenge, the nonce coefficient, the key aggregation coefficients and the
nonce itself — so a wider-curve MuSig2 is a *different scheme*, not the same
scheme with a parameter changed.

## Run

The three packages form a workspace. `vendor/musig2` is the entry point; the
root crate holds the original width analysis, kept for reference.

```bash
cargo test --workspace

# Full test suite across all four backends
cd vendor/secp   && for f in secp256k1 k256 p384 p521; do \
                    cargo test --no-default-features --features $f --lib; done
cd ../musig2     && cargo test --lib \
                    && cargo test --features rand --test party_counts \
                    && cargo test --no-default-features --features p521,rand \
                         --test p521_musig2 --test party_counts

# Benchmarks
cargo bench --features rand                                       # secp256k1
cargo bench --no-default-features --features p521,rand --bench protocol
```

`FOUR-CURVES.md` has the results; `PUBLISHING.md` has the reproduction notes.

## What the measurements show

### The mechanical half works

Deriving the six wire widths from a curve reproduces musig2 0.1.1's hardcoded
literals exactly for secp256k1. A test asserts it:

```
secp256k1   n=256  scalar=32  point=33  secN=64  pubN=66  psig=32  sig=64
```

Those are `SEC_NONCE_SIZE`, `PUB_NONCE_SIZE`, `PARTIAL_SIGNATURE_SIZE` and
`SCHNORR_SIGNATURE_SIZE` as written in the crate.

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

The fork implements both constructions and asserts they **disagree**, in a test
named `shake256_is_a_prefix_extension_of_sha256_not_equal_to_it`, specifically to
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

## Layout

| Path | What it is |
|---|---|
| `vendor/musig2/` | **The entry point.** Fork of `musig2` 0.1.1: protocol over any backend |
| `vendor/secp/` | Fork of `secp` 0.3.0: the curve abstraction, four backends |
| `analysis/` | The original width analysis, kept for reference |

### Documents describing current state

| Document | What it covers |
|---|---|
| `ADVERSARIAL.md` | **Every defect, fixed and open, and what each does not enable** |
| `PROVENANCE.md` | What changed from upstream, and why a new repo |
| `FOUR-CURVES.md` | Test and benchmark results, including party counts 3–21 |
| `PERFORMANCE.md` | The original measurements, and what they are not |
| `PUBLISHING.md` | Why this carries no version number |
| `NOTICE`, `LICENSE`, `PROVENANCE` | Attribution. Both upstream crates are Unlicense. |

### Investigation notes

`docs/notes/` holds eight dated records of how the fork came to exist. Each
describes the state at the time it was written; several describe states that have
since changed, and say so. Start with [`docs/notes/README.md`](docs/notes/README.md)
for the index, or `docs/notes/HASH-RESEARCH.md` for the hash analysis.

| Note | Subject |
|---|---|
| `docs/notes/RUST-CRATE-AUDIT.md` | Why upstream musig2 0.1.1 cannot be retargeted |
| `docs/notes/BITVM2-COUPLING.md` | The Taproot stop, traced through goat's bridge |
| `docs/notes/BITVM-GC-COMMITTEE.md` | Three more couplings in bitvm-gc's committee path |
| `docs/notes/FORK-ATTEMPT.md` | Vendoring both crates and switching to P-384 |
| `docs/notes/P521-FEASIBILITY.md` | P-521: what it took, and a correction |
| `docs/notes/HASH-RESEARCH.md` | Which hash each curve needs, and who says so |
| `docs/notes/HASH-ABSTRACTION.md` | Making the hash a parameter |
| `docs/notes/HASH-THREADING.md` | Moving ten call sites onto the trait |

## What this is not

**It is not production software, and it should not be published as a library.**
Six defects were found and fixed. Two assurance gaps remain open, and one is
disqualifying on its own: none of the wide-curve paths has been tested against an
adversary. `ADVERSARIAL.md` records all eight; `PUBLISHING.md` explains why
the answer is not yet.

The secp256k1 path is byte-identical to BIP-327 and is the only part with a
claim to readiness. The P-384 and P-521 paths are measurement devices.

It is also not compatible with musig2 0.1.1 on *any* curve beyond secp256k1,
because the hash differs. That was the finding, and building the protocol
generically confirmed it rather than changed it.

An earlier revision of this section said the protocol was not implemented here.
That stopped being true: `vendor/musig2` now signs and verifies on all four
backends, including full multi-party sessions at 2 through 21 parties.

## The larger point

The three audit documents describe couplings below the crate: Taproot sighashing
and witness format, deterministic nonces folded into a consensus hash, BIP-32 key
derivation. Those are consensus-level and protocol-level constraints respectively.

No amount of retargeting musig2 addresses them. Any proposal that frames "port
MuSig2 to P-521" as a library upgrade is missing the layer that matters.

## License

Upstream is **Unlicense** (public domain) for both `musig2` 0.1.1 and `secp`
0.3.0. This fork has no `LICENSE` file yet — see `PUBLISHING.md`, which is one
of the things blocking publication.

An earlier revision of this section claimed "MIT OR Apache-2.0". That was never
true and contradicted the vendored crates' own manifests.