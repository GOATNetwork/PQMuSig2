# What moving BitVM2's covenant key off secp256k1 would actually require

Follow-up to `RUST-CRATE-AUDIT.md`. That audit stopped at the musig2 crate.
This one traces the coupling all the way down, because the crate is the *least*
of the problems.

## The dependency chain

```
bitvm-node
  -> goat (GOATNetwork/BitVM, branch gc-v2)
     -> bridge/src/transactions/signing_musig2.rs      <- the wiring
     -> bridge/src/transactions/pre_signed_musig2.rs   <- nonce signing
     -> musig2 0.1.1
        -> secp 0.3.0
           -> k256 0.13.4                (secp256k1 only)
     -> bitcoin 0.32.8 (rust-bitcoin)
        -> secp256k1                     (Taproot, sighash, XOnlyPublicKey)
```

The musig2 crate is one link. Below it sits rust-bitcoin, which is itself
secp256k1-only, and above it sits Taproot sighashing, which is secp256k1-only
*by consensus rule*.

## Five layers, five blockers

### 1. rust-bitcoin is secp256k1-only

`bitcoin-0.32.8/Cargo.toml` depends on `secp256k1` unconditionally. Every
Taproot primitive — `XOnlyPublicKey`, `TapTweakHash`, `Scalar`, the schnorr
`Signature` — is built on that one curve. There is no feature flag to change it.

This is not a musig2 problem. It is a *Bitcoin* problem: Taproot is defined
over secp256k1. A P-521 signature cannot spend a Taproot output, period.

### 2. The signing path is Taproot sighash

`signing_musig2.rs` calls:

```rust
let sighash = SighashCache::new(tx)
    .taproot_script_spend_signature_hash(
        input_index,
        &Prevouts::All(prevouts),
        leaf_hash,
        sighash_type,
    )
```

and `pre_signed_musig2.rs` finalizes with:

```rust
let final_signature = bitcoin::taproot::Signature {
    signature: signature.into(),
    sighash_type,
};
tx_mut.input[input_index].witness.push(final_signature.serialize());
```

The aggregate is pushed as a **Taproot witness signature**. Consensus will
verify it with `OP_CHECKSIG`/`OP_CHECKSIGVERIFY` over secp256k1. A P-521
aggregate is not a valid Taproot witness, so it cannot spend anything.

**This is the hard stop.** Everything below it is engineering; this is a
consensus-rule change, which means a soft fork, which means the 3338 design's
whole problem.

### 3. Nonces are authenticated with secp256k1 Schnorr

`pre_signed_musig2.rs` signs each public nonce with the verifier's secp256k1
key:

```rust
let nonce_signature = context
    .verifier_keypair
    .sign_schnorr(get_nonce_message(&secret_nonce.public_nonce()));
```

where

```rust
pub fn get_nonce_message(nonce: &PubNonce) -> Message {
    let nonce_hash = sha256::Hash::hash(nonce.to_bytes().as_slice());
    Message::from_digest_slice(nonce_hash.as_ref()).expect(...)
}
```

So nonce authentication is a *second* secp256k1 signature, independent of the
MuSig2 aggregate. Moving the covenant key to P-521 moves this too, and it is
verified by `verify_public_nonce` on every receive.

### 4. Public keys are `bitcoin::PublicKey`

```rust
let pubkeys: Vec<Point> = Vec::from_iter(
    context.n_of_n_public_keys.iter()
        .map(|&public_key| public_key.inner.into()),
);
```

`public_key.inner` is a `secp256k1::PublicKey`. The `.into()` converts to
musig2's `Point`. There is no P-521 equivalent in the bitcoin crate to convert
from.

Note the source comment on that line:

```rust
// TODO: The tests will reveal whether this conversion works as expected.
```

That conversion has been a known soft spot since the file was written.

### 5. The musig2 crate itself

Per `RUST-CRATE-AUDIT.md`: hardcoded order, hardcoded scalar width, SHA-256
nonce hash at 32 bytes, 33-byte point serialization, four wire-size constants.

## What it would take, in order

| # | Change | Blocks on | Type |
|---|---|---|---|
| 1 | A curve abstraction that is not secp256k1 | Nothing exists | New crate |
| 2 | MuSig2 retargeted onto it | (1) | Rewrite |
| 3 | Nonce authentication off secp256k1 Schnorr | (1), (2) | Rewrite |
| 4 | Public key type off `bitcoin::PublicKey` | rust-bitcoin | Upstream change |
| 5 | A signature format consensus accepts | **Soft fork** | Consensus |
| 6 | Taproot replaced, or a new output type | (5) | The 3338 design |

Steps 1–4 are hard engineering. Step 5 is not engineering at all — it is a
consensus change, and it is exactly what the December 2026 proposal exists to
address.

## The conclusion this forces

**BitVM2's covenant key cannot move to P-521 incrementally.** The presigned
transaction graph is spent through Taproot, and Taproot is secp256k1. There is
no path that keeps the covenant emulation intact while changing the curve
underneath it.

This is consistent with what the Delving threads concluded independently, but
the code makes it concrete:

- `bitcoin-l2-pq-migration.md` §11.1: the MuSig2 covenant key fails because the
  aggregate's discrete logarithm falls, and "any replacement must therefore
  remove the *aggregated key* from the script, not merely swap the signature
  algorithm on a single spend."
- The three options there — P-521 MuSig2 in a disableable leaf, N separate
  SHRINCS signatures, or a template covenant opcode — all require the new
  output type from 3338 first.

So the sequencing is forced:

1. The new output type lands (3338, drafts due January 2027).
2. Only then can a covenant be expressed without a Taproot key path.
3. Only then can the curve question be revisited at all.

Until (1), BitVM2's covenant key stays secp256k1, and the honest posture is the
one `bitcoin-l2-pq-migration.md` already recommends: bound the exposure, do not
pretend the curve change is available.

## A note on what would *not* help

Switching musig2's hash to SHAKE256, or widening its scalars, does not unlock
anything here. Those are crate-internal changes. The binding constraint is
Taproot, which is one layer below and is a consensus rule.

Any proposal that frames "port MuSig2 to P-521" as a library-upgrade task is
missing the layer that actually matters.

## References

- `/data/stephen/bitvm-node/Cargo.toml` — musig2 0.1.0, goat git dep
- `goat` bridge: `bridge/src/transactions/signing_musig2.rs`,
  `pre_signed_musig2.rs` (checkout `bitvm-304f1f7f8f87d164/c620dbf`)
- [rust-bitcoin 0.32.8](https://crates.io/crates/bitcoin/0.32.8)
- [musig2 0.1.1](https://github.com/conduition/musig2)
- `RUST-CRATE-AUDIT.md` — the crate-level audit
- `bitcoin-l2-pq-migration.md` §11.1 — the covenant replacement analysis

Traced 8 December 2026 against vendored sources.