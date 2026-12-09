# Publishing this fork

What it would take to publish, and why the current answer is *not yet*.

## The short answer

Do not publish a version. The six conformance and correctness defects recorded
in `ADVERSARIAL.md` are fixed. Two assurance gaps are not, and one of them is
disqualifying on its own: **the fork has never been tested against an
adversary.**

No test of nonce reuse or rogue-key behaviour exists. Those are the two attacks
that recover keys in MuSig2. Until they are covered, no statement about safety
is available, and a release would imply one.

That is a smaller obstacle than it was when this document was first written, and
a larger one than the defect count suggested.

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

### 2. The fixes changed behaviour, and landed as one batch

Defects 1, 2, 3, 5 and 6 from `ADVERSARIAL.md` all change output on P-384 and
P-521. They landed together in one commit, which is correct: anyone who tried an
earlier build of those backends gets incompatible signatures, and a single batch
at least makes that boundary legible.

secp256k1 is unaffected throughout, which is the property that matters most. The
BIP-327 compatibility test still passes, and
`secp256k1_selects_sha256_and_stays_byte_compatible` asserts the tagged digest
matches the BIP-340 construction byte for byte.

None of the six is exploitable for key recovery. That is argued in
`ADVERSARIAL.md` and pinned by
`hash_selection::the_coefficient_hash_is_not_narrower_than_the_order`.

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

1. ~~Fix defects 1–6.~~ **Done.**
2. ~~Decide the P-384 hash.~~ **Done** — SHA-384, the approved pairing.
3. ~~Pick a license.~~ **Done** — Unlicense, matching upstream.
4. **Add the adversarial tests.** Nonce reuse and rogue-key first; those are the
   two that recover keys. Invalid-curve and fuzzing after.
5. **Audit or measure the reduction.** Or state plainly that it is unaudited and
   leave the wide curves out of scope.
6. **Then** pick a version.

Step 4 is the gating item. Step 5 may need someone else. Step 6 is trivial once
the others are done.

## The recommendation

Publish the research, not the library.

The interesting output here is not a working P-521 MuSig2 — it is the set of
findings: that the hash choice is not a parameter, that a library flag is not a
mathematical fact, that a 521-bit order breaks byte-alignment assumptions in
ways that surface only under benchmarking, and that three documents can agree on
a false claim because nothing checked it.

Those findings stand on their own and are written up across
`docs/notes/HASH-RESEARCH.md`, `docs/notes/P521-FEASIBILITY.md`, `FOUR-CURVES.md` and
`ADVERSARIAL.md`. The code is the evidence for them. Releasing it as a library
adds a stability claim the evidence does not support.