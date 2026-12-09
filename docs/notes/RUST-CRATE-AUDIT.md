# Can the BitVM MuSig2 crate be moved to P-384 / P-521?

> **This audits upstream musig2 0.1.1 and upstream secp 0.3.0**, not the fork.
> Every claim below is about the code as published, and remains true of it. The
> fork under `vendor/` has since added `p384` and `p521` features and derives
> the widths this document identifies as hardcoded — see `../../PROVENANCE.md` for what
> changed and `../../FOUR-CURVES.md` for the results.
>
> The document is kept because the coupling analysis is what the fork was built
> from, and because "the upstream crate cannot do this" is a different claim from
> "a fork of it can". Both are true.

**No, not by changing parameters. The crate is hardcoded to secp256k1 at every
layer, and the abstraction that looks generic is not.**

This is a source audit of the crate BitVM2 actually uses, not of a rewrite.

## What BitVM2 uses

From `/data/stephen/bitvm-node/Cargo.toml` and its lockfile:

```toml
musig2  = { version = "0.1.0", features = ["serde", "rand"] }
secp256k1 = { version = "0.29.1", features = ["global-context"] }
```

Resolved to **musig2 0.1.1** (conduition), backed by **k256 0.13.4** (RustCrypto),
with a `secp` 0.3.0 crate in between providing the curve abstraction.

So the stack is:

```
bitvm2-node
  -> musig2 0.1.1        (protocol)
     -> secp 0.3.0       (curve abstraction)
        -> k256 0.13.4   (secp256k1 only)
```

## Why it cannot be retargeted

### 1. The `secp` abstraction supports two features, both secp256k1

`secp-0.3.0/Cargo.toml`:

```toml
[features]
default = ["secp256k1"]
k256 = ["dep:k256"]
secp256k1 = ["dep:secp256k1"]
```

`secp-0.3.0/src/lib.rs`:

```rust
#[cfg(all(not(feature = "secp256k1"), not(feature = "k256")))]
compile_error!("At least one of the `secp256k1` or `k256` features must be enabled.");
```

There is no P-384 or P-521 feature. `k256` and `secp256k1` are two bindings to
the **same** 256-bit curve. The "flexible" abstraction is flexible across two
implementations of one curve, not across curves.

### 2. The curve order is a hardcoded 32-byte literal

`secp-0.3.0/src/scalars.rs`:

```rust
/// This is a big-endian representation of the secp256k1 curve order `n`.
const CURVE_ORDER_BYTES: [u8; 32] = [
    0xFF, 0xFF, ..., 0x41, 0x41,
];
```

And `Scalar` wraps `k256::NonZeroScalar` directly:

```rust
pub struct Scalar {
    pub(crate) inner: k256::NonZeroScalar,
}
```

The scalar type is not generic over a curve. It *is* secp256k1's scalar.

### 3. Every wire size is a hardcoded constant

`musig2-0.1.1/src/nonces.rs`:

```rust
pub const SEC_NONCE_SIZE: usize = 64;   // 2 x 32
pub const PUB_NONCE_SIZE: usize = 66;   // 2 x 33
```

`musig2-0.1.1/src/signing.rs`:

```rust
pub const PARTIAL_SIGNATURE_SIZE: usize = 32;
```

`musig2-0.1.1/src/signature.rs`:

```rust
pub const SCHNORR_SIGNATURE_SIZE: usize = 64;
```

On P-521 these become 132, 134, 66, 132. None is derivable; each is a literal.

### 4. The nonce hash is SHA-256, fixed at 32 bytes

`musig2-0.1.1/src/nonces.rs`, `SecNonceBuilder::build()`:

```rust
let nonce_seed_hash: [u8; 32] = tagged_hashes::MUSIG_AUX_TAG_HASHER
    .clone()
    .chain_update(self.nonce_seed_bytes)
    .finalize()
    .into();

let mut hasher = tagged_hashes::MUSIG_NONCE_TAG_HASHER
    .clone()
    .chain_update(xor_bytes(&seckey_bytes, &nonce_seed_hash));
...
let hash1 = <[u8; 32]>::from(hasher.clone().chain_update([0]).finalize());
let hash2 = <[u8; 32]>::from(hasher.clone().chain_update([1]).finalize());

let k1 = match MaybeScalar::reduce_from(&hash1) { ... };
```

The tag digests in `tagged_hashes.rs` are precomputed SHA-256 constants:

```rust
/// sha256(b"MuSig/nonce")
const MUSIG_NONCE_TAG_DIGEST: [u8; 32] = [ 0xF8, 0xC1, ... ];
```

**This is the CVE-2024-31497 exposure, structurally.** A 32-byte SHA-256 output
reduced mod a 521-bit order leaves the top 465 bits of the nonce range
unreachable. On secp256k1 (256-bit order) the output is wider than the modulus
and the reduction is well-behaved. On P-521 it is the opposite, and the bias is
not a corner case — it is the only case.

### 5. Point serialization is fixed at 33 bytes

`secp-0.3.0/src/points.rs`:

```rust
pub fn serialize(&self) -> [u8; 33] { ... }
```

P-521 compressed points are 67 bytes.

## What this means for the migration proposal

The proposal I wrote earlier treats "MuSig2 on P-521" as a re-specification
task: widen the hash, widen the scalars, port the protocol. That is correct as
a *specification* statement and wrong as an *engineering* one, because it
implies the existing implementation can be adapted.

It cannot be adapted. Retargeting requires:

| Layer | Change | Effort |
|---|---|---|
| `secp` | New curve feature, generic `Scalar`/`Point` over the curve | Rewrite of the abstraction |
| `k256` | Substitute a P-384/P-521 curve crate | New dependency, no RustCrypto equivalent with the same API |
| `musig2` nonces | SHA-256 → SHAKE256, `[u8;32]` → variable width | Protocol change, not a parameter change |
| `musig2` sizes | Four constants → curve-derived | Mechanical, but every consumer breaks |
| Tagged hashes | Precomputed SHA-256 digests → SHAKE256 | New tag constants, new domain separation |

The tagged-hash change is the one that cannot be done silently. Replacing
SHA-256 with SHAKE256 changes every hash in the protocol, which changes every
signature, which means **the new MuSig2 is not compatible with the old one at
any level** — not at the wire format, not at the transcript, not at the test
vectors. It is a new scheme wearing an old name.

## Correction to my earlier work

My Python fork verified that MuSig2's *protocol structure* ports across curves.
That claim stands and is tested. But it proved nothing about this crate, because
the crate does not have a portable protocol structure to test — it has
secp256k1 baked into its types, its constants, and its hash choices.

The honest statement is:

- **Protocol**: ports. Verified, with width fixes.
- **This implementation**: does not port. It would have to be rewritten, and
  the rewrite changes the hash function, which makes it a new scheme.

## References

- BitVM2 dependency: `/data/stephen/bitvm-node/Cargo.toml` line 69
- [musig2 0.1.1](https://github.com/conduition/musig2) — conduiton's crate
- [secp 0.3.0](https://crates.io/crates/secp) — the curve abstraction
- [CVE-2024-31497](https://nvd.nist.gov/vuln/detail/CVE-2024-31497) — biased P-521 nonces
- [BIP-327](https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki)

Audited 8 December 2026 against the vendored crate sources in
`~/.cargo/registry/src/`.