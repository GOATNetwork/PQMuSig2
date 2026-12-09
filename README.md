# PQMuSig2

MuSig2 (BIP-327) Schnorr multisignatures on secp256k1, P-384 and P-521. A fork
of [musig2](https://github.com/conduition/musig2) 0.1.1 and
[secp](https://github.com/conduition/secp) 0.3.0 with the curve chosen at build
time.

- **secp256k1** is byte-identical to BIP-327.
- **P-384 and P-521** each run a named ciphersuite, `PQMuSig2-P384-SHA384-v0`
  and `PQMuSig2-P521-SHAKE256-v0`. SHA-256's 32 bytes cannot reach every
  scalar of a 384- or 521-bit order, so a wider curve needs a wider hash, and
  that makes it a different scheme. The suites use RFC 9380 hashes; an
  independent Python implementation generates their test vectors
  ([`docs/CIPHERSUITES.md`](docs/CIPHERSUITES.md)).

None of these curves resists a quantum computer. The repo measures what moving
BitVM2's MuSig2 off secp256k1 onto a wider curve costs.

> **Research code.** Read [`ADVERSARIAL.md`](ADVERSARIAL.md) first: 18 defects
> recorded, 15 fixed. Three are open: the P-384 and P-521 reduction has no
> constant-time audit, those paths have never been tested against an
> adversary, and an adaptor point is not bound into the nonce coefficient. The
> P-384 and P-521 paths are measurement devices.

## Performance

| | secp256k1 | P-384 | P-521 |
|---|---:|---:|---:|
| Public key (x-only) | 32 B | 48 B | 66 B |
| Signature | 64 B | 96 B | 132 B |
| Public nonce, per signer | 66 B | 98 B | 134 B |
| Partial signature, per signer | 32 B | 48 B | 66 B |

| Median time | secp256k1 (libsecp256k1) | secp256k1 (k256) | P-384 | P-521 |
|---|---:|---:|---:|---:|
| Sign, one signer | 37 µs | 75 µs | 848 µs | 965 µs |
| Verify | 84 µs | 170 µs | 2.01 ms | 2.05 ms |
| Key aggregation, 4 keys | 133 µs | 304 µs | 3.64 ms | 3.90 ms |
| 2-of-2 session, end to end | 0.87 ms | 2.28 ms | 23.9 ms | 23.2 ms |

P-384 and P-521 run 10–13× slower than k256, the like-for-like baseline: all
three are RustCrypto curves. Against libsecp256k1 they are 23–29× slower. The
session row covers both signers' nonces and partial signatures, aggregation,
and verifying the result (`aggregate_and_verify` in
`musig2/benches/protocol.rs`). Signers hold a `Keypair`, so the public key is
derived once, not per signature.

Criterion, one pinned core of a shared Xeon Platinum 8375C, rustc 1.100,
2026-12-09.

## Run

```bash
cd musig2
cargo test --features rand                                    # secp256k1
for f in k256 p384 p521; do cargo test --no-default-features --features $f,rand --lib --tests; done
python3 -I reference/suites.py --check                        # regenerate the suite vectors
cargo bench --features rand                                   # secp256k1 (libsecp256k1)
cargo bench --no-default-features --features p521,rand        # or k256, p384
```

## Docs

| | |
|---|---|
| [`ADVERSARIAL.md`](ADVERSARIAL.md) | Every defect, fixed and open |
| [`docs/CIPHERSUITES.md`](docs/CIPHERSUITES.md) | The P-384 and P-521 suites and their test vectors |
| [`docs/FOUR-CURVES.md`](docs/FOUR-CURVES.md) | Test results, including sessions of 3 to 21 parties |
| [`docs/WIDTH-ANALYSIS.md`](docs/WIDTH-ANALYSIS.md) | Why a wider curve is a different scheme |
| [`docs/PROVENANCE.md`](docs/PROVENANCE.md) | What changed from upstream |
| [`docs/PUBLISHING.md`](docs/PUBLISHING.md) | Why this carries no version number |

`musig2/` is the protocol, `secp/` the four curve backends, `analysis/` the
original width analysis.

## License

Unlicense, matching both upstream crates. See [`NOTICE`](NOTICE) for
attribution.
