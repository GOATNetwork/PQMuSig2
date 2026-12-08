# bitvm-gc: the committee path couples deeper than the bridge

Third in the series. `RUST-CRATE-AUDIT.md` covered the musig2 crate.
`BITVM2-COUPLING.md` covered goat's bridge wiring and the Taproot stop. This
one covers `crates/bitvm-gc/src/committee/api.rs`, which bitvm-node uses for
its own committee pre-signing — and which turns out to add two couplings the
bridge path does not have.

## Coupling 6: deterministic nonces from a fixed-width HKDF seed

`committee/api.rs`:

```rust
pub(crate) fn generate_nonce(
    signer_keypair: Keypair,
    seed: &[u8],
    index: usize,
) -> (SecNonce, PubNonce, SchnorrSignature) {
    let nonce_seed =
        hkdf_derive_bytes(seed, COMMITTEE_NONCE_HKDF_SALT,
                          format!("nonce/{index}").as_bytes(), 32);
    let nonce_seed: [u8; 32] =
        nonce_seed.try_into().expect("hkdf output length is fixed to 32 bytes");
    let sec_nonce = SecNonce::build(nonce_seed).build();
    ...
}
```

The committee does **not** draw nonces from the OS. It derives them
deterministically from a seed via HKDF, at a **hardcoded 32-byte output**.

This is a deliberate design choice — deterministic nonces mean committee
members can regenerate the same nonce set without coordinating, which matters
when every committee member must pre-sign dozens of transactions per slot
(`take1_pre_sign_num`, `disprove_pre_sign_num`, and so on).

But it means the nonce entropy is bounded by that 32-byte HKDF output before
musig2 ever sees it. On secp256k1, 32 bytes is exactly the scalar width and the
entropy is fine. On P-521 the scalar is 66 bytes, so:

- The HKDF output would have to widen to 66 bytes, or
- The nonce would carry at most 256 bits of entropy against a 521-bit scalar.

Either way this is a protocol change in bitvm-gc, not in musig2. And unlike the
bridge path, which draws fresh randomness per nonce
(`SecNonce::build(&mut rand::rngs::OsRng)`), here the determinism is load
bearing: changing the derivation changes every pre-signed transaction the
committee has already produced.

## Coupling 7: nonces are committed to in a consensus hash

`committee_nonce_consensus_hash` folds the committee's public nonces, its
public keys, and a digest of every presign sighash into a SHA-256 transcript:

```rust
let mut hasher = Sha256::new();
hasher.update(COMMITTEE_NONCE_CONSENSUS_DOMAIN);
hasher.update(graph.parameters.instance_parameters.instance_id.as_bytes());
hasher.update(graph.parameters.graph_id.as_bytes());
hasher.update(graph.parameters.parameters_hash()?);
hasher.update(committee_presign_sighash_digest(graph)?);
...
for (committee_pubkey, pub_nonces) in committee_pubkeys.iter().zip(ordered_pub_nonces) {
    hasher.update(committee_pubkey.to_bytes());
    let encoded = serde_json::to_vec(pub_nonces)?;
    ...
}
```

This hash is what committee members agree on before signing. It is serialized
with `serde_json`, so **the wire format of `PubNonce` is part of the consensus
transcript**.

`PubNonce` is 66 bytes on secp256k1 (two 33-byte points). Its JSON encoding is
whatever `serde` produces for that type. Widen the point to 67 bytes and the
JSON changes; change the JSON and this hash changes; change the hash and every
committee member computes a different transcript.

So the nonce wire format is not an implementation detail here. It is committed
to.

## Coupling 8: nonce authentication is per-signature Schnorr

Confirmed again on this path, and it is the same shape as the bridge:

```rust
let nonce_signature = signer_keypair.sign_schnorr(get_nonce_message(&pub_nonce));
```

verified by `verify_nonce_signatures` / `verify_vec` over `XOnlyPublicKey` and
`secp256k1::schnorr::Signature`. Every public nonce carries an independent
secp256k1 Schnorr signatureattaching it to a committee member.

## Coupling 9: keys are BIP-32 derived on secp256k1

`keys.rs`:

```rust
use bitcoin::{
    bip32::{ChildNumber, DerivationPath, Xpriv},
    key::Keypair,
    secp256k1::{SECP256K1, SecretKey},
};
...
const BITVM_BIP32_ROOT_DOMAIN: &[u8] = b"bitvm_bip32_root";
const PURPOSE_BITVM_GC_DERIVATION: u32 = 2345;
```

Committee keys come from a BIP-32 tree over secp256k1, with a domain-separated
root and a purpose constant. This is the xpub machinery the 3338 design says
P-521 would preserve — and it is exactly what has to be re-specced, since
BIP-32's HMAC-SHA512 output is 64 bytes and a P-521 key needs 66.

## What the committee path adds to the picture

The bridge analysis concluded that the curve question is blocked by Taproot.
The committee path shows the block is deeper still, because bitvm-gc has
**baked secp256k1 widths into its own consensus-relevant structures**:

| Coupling | Where | Why it matters |
|---|---|---|
| Taproot sighash + witness | goat bridge | Consensus rule; hard stop |
| Nonce Schnorr auth | bridge + bitvm-gc | Second independent secp256k1 signature |
| `bitcoin::PublicKey` | both | rust-bitcoin is secp256k1-only |
| musig2 crate internals | musig2 | Hardcoded order, widths, SHA-256 |
| **Deterministic 32-byte HKDF nonce** | **bitvm-gc** | Entropy ceiling; determinism is load bearing |
| **serde_json nonce format in consensus hash** | **bitvm-gc** | Wire format is committed to |
| **BIP-32 over secp256k1** | **bitvm-gc** | 64-byte HMAC vs 66-byte key |

The last three are new. They mean that even if Taproot were solved by the 3338
output type, bitvm-gc's committee pre-signing would still need its own
re-specification: a wider deterministic nonce derivation, a new consensus hash
transcript, and a BIP-32 variant for the wider curve.

## The sequencing, restated

1. The 3338 output type lands (drafts due January 2027). This unblocks
   expressing a covenant without a Taproot key path.
2. A non-Taproot signature format is accepted by consensus.
3. musig2 (or a successor) is retargeted, including its hash function — which
   makes it a new scheme, not a port.
4. bitvm-gc re-speccs its deterministic nonce derivation and its consensus
   hash transcript.
5. BIP-32 is re-specced for the wider curve.

Steps 3–5 are only reachable after 1–2. And step 3 changes the hash function,
which means steps 4 and 5 are rewrites rather than parameter changes.

## Practical implication

For anyone running BitVM2 today: there is no configuration change, dependency
bump, or parameter tweak that moves the covenant key or the committee keys off
secp256k1. The exposure is bounded by the consensus layer, and the honest
posture remains the one `bitcoin-l2-pq-migration.md` §11.1 recommends — bound
the exposure, keep a post-quantum backup path, and do not represent the curve
change as available.

## References

- `/data/stephen/bitvm-node/crates/bitvm-gc/src/committee/api.rs`
- `/data/stephen/bitvm-node/crates/bitvm-gc/src/keys.rs`
- `RUST-CRATE-AUDIT.md` — musig2 crate audit
- `BITVM2-COUPLING.md` — goat bridge wiring and the Taproot stop
- `bitcoin-l2-pq-migration.md` §11.1 — covenant replacement analysis

Traced 8 December 2026 against the working tree.