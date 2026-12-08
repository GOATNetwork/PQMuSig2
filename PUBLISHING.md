# Publishing this fork

What it would take to publish, and why the current answer is *not yet*.

## The short answer

Do not publish a version. This is a working fork with four open defects and no
adversarial testing. A release implies a stability claim the code does not
support, and the defect record in `ADVERSARIAL.md` would have to ship with it
regardless — which is an argument for keeping it private until the defects are
closed.

If the goal is to share the work rather than release a library, publish it as a
research artifact with the defect record attached and no version number. That is
honest about what it is.

## What blocks publication

### 1. No LICENSE file

The repo root has none. Both vendored crates are **Unlicense** (public domain):

```
vendor/musig2/Cargo.toml:37:license = "Unlicense"
vendor/secp/Cargo.toml:26:license  = "Unlicense"
```

Unlicense imposes no obligations, so inheriting it is straightforward. But the
fork must still say what it is. Two options:

- **Unlicense**, matching upstream. Simplest, and consistent with the code it
  derives from.
- **A permissive license with attribution**, if the fork wants a copyright
  statement. Then upstream's Unlicense status must be noted, since Unlicense
  gives you nothing to attribute *to* legally — only ethically.

Either way the fork should record that it derives from
`conduition/musig2` 0.1.1 and `secp` 0.3.0. Right now the vendored sources carry
no SPDX or copyright headers at all, so provenance lives only in `Cargo.toml`.

### 2. Four open defects, three of them behavioural

From `ADVERSARIAL.md`:

| # | Defect | Fixes behaviour? |
|---|---|---|
| 1 | `hash_pubkeys` hardcoded to SHA-256 | yes — changes every wide-curve aggregate key |
| 2 | nonce length prefixes 33/32 | yes — changes nonce derivation |
| 3 | `hasher_for_order` binary switch | yes — changes every wide-curve hash |
| 4 | taproot tweak ungated on wide curves | no — additive gating |

Defects 1, 2 and 3 all change output on P-384 and P-521. They must land
together, with a version bump, or anyone who tried an earlier build gets
incompatible signatures with no warning.

None is exploitable for key recovery. That is argued in `ADVERSARIAL.md` and
pinned by `hash_selection::the_coefficient_hash_is_not_narrower_than_the_order`.
They are conformance and API-hazard defects, and publishing over them would mean
publishing a scheme whose wire format nobody can state precisely.

### 3. No adversarial testing

`ADVERSARIAL.md` defect 6. The fork has never been tested for:

- nonce reuse, the classic MuSig2 key-recovery attack
- rogue-key attacks, where a signer cancels another's coefficient
- invalid-curve and point-compression attacks on the decompression paths
- fault and side-channel analysis
- fuzzing of the decode paths

Correctness testing is extensive — full sessions at 2, 3, 5, 7, 11, 13, 17 and
21 parties across four curves. None of that touches an adversary.

This is the gating item. Until it is addressed, no statement about safety is
available, and publishing implies one.

### 4. The wide-curve reductions are unaudited

P-384 and P-521 reduction defers to `elliptic-curve`'s `Reduce` rather than the
original's hand-rolled constant-time circuit. RustCrypto's own caveat applies:

> it has not been thoroughly assessed to ensure that generated assembly is
> constant time on common CPU architectures.

Not resolvable by testing. Needs audit or measurement.

## If you publish anyway

The minimum honest package:

1. `ADVERSARIAL.md` at the repo root, not buried in a subdirectory.
2. `README.md` stating that the secp256k1 path is BIP-327 compatible and the
   wide-curve paths are measurement devices.
3. A `LICENSE` file, and provenance noting the two upstream crates.
4. No semantic version. A date-stamped commit, or `0.0.0`.
5. The defect list in the README, not only in a linked file. Readers who do not
   open the link should still learn that four defects are open.

## What a defensible release path looks like

In order, because each step depends on the previous:

1. **Fix defects 1, 2, 3, 4 together.** They all touch wide-curve output. One
   commit, one version bump, one note in the changelog.
2. **Add the adversarial tests.** Nonce reuse and rogue-key first; those are the
   two that recover keys. Invalid-curve and fuzzing after.
3. **Decide the P-384 hash deliberately.** SHAKE256@48 works and is wider than
   SHA-384. SHA-384 is the FIPS-approved pairing and an exact fit. Either is
   fine; the current state is neither, by accident.
4. **Audit or measure the reduction.** Or state plainly that it is unaudited and
   leave the wide curves out of scope.
5. **Then** pick a license and a version.

Steps 1 and 2 are engineering. Step 3 is a decision. Step 4 may need someone
else. Step 5 is trivial once the others are done.

## The recommendation

Publish the research, not the library.

The interesting output here is not a working P-521 MuSig2 — it is the set of
findings: that the hash choice is not a parameter, that a library flag is not a
mathematical fact, that a 521-bit order breaks byte-alignment assumptions in
ways that surface only under benchmarking, and that three documents can agree on
a false claim because nothing checked it.

Those findings stand on their own and are written up across
`HASH-RESEARCH.md`, `P521-FEASIBILITY.md`, `FOUR-CURVES.md` and
`ADVERSARIAL.md`. The code is the evidence for them. Releasing it as a library
adds a stability claim the evidence does not support.