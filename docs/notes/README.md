# Investigation notes

Dated records of how this fork came to exist. Each was written at the point the
work it describes was done, and several describe a state that has since changed.

They are kept because the reasoning matters more than the conclusion, and
because a record that is quietly corrected loses information. Where a claim here
is no longer true, a note at the top of the document says so and points at
whatever supersedes it.

For current state, read the documents at the repository root:

| Document | What it covers |
|---|---|
| `../../README.md` | entry point |
| `../../ADVERSARIAL.md` | every defect, fixed and open |
| `../../PROVENANCE.md` | what changed from upstream |
| `../../FOUR-CURVES.md` | test and benchmark results |
| `../../PUBLISHING.md` | why there is no release |

## The notes, in the order they were written

### The audit series

Three documents, in sequence.

| Note | Subject |
|---|---|
| `RUST-CRATE-AUDIT.md` | Can upstream musig2 0.1.1 be moved to P-384 or P-521? No. Where it is hardcoded. |
| `BITVM2-COUPLING.md` | The Taproot coupling, below the crate, traced through goat's bridge. |
| `BITVM-GC-COMMITTEE.md` | Three more couplings in bitvm-gc's committee path. |

The first audits upstream and remains accurate of upstream. The fork has since
done what it said could not be done by changing parameters, which is a different
claim from the one it makes.

The second and third are about couplings below the library — consensus sighashing
and witness format, committee key derivation. No amount of retargeting musig2
addresses them, and that conclusion is unaffected by anything the fork built.

### The fork itself

| Note | Subject |
|---|---|
| `FORK-ATTEMPT.md` | Vendoring both crates and switching to P-384. The couplings, in the order hit. |
| `P521-FEASIBILITY.md` | Whether P-521 was achievable. It was. Contains a correction. |

`FORK-ATTEMPT.md` is scoped to the P-384 stage. Its claim that musig2 was
untouched was true then and is not true now.

`P521-FEASIBILITY.md` contains one of the corrections this repository records:
an earlier document claimed no RustCrypto crate exposes secp521r1 with the
`elliptic-curve` trait surface. The `p521` crate has existed since 2018. The real
obstacle was version skew.

### The hash

| Note | Subject |
|---|---|
| `HASH-RESEARCH.md` | Which hash each curve needs, and who specifies it. FIPS, RFC, OpenSSL tested. |
| `HASH-ABSTRACTION.md` | Making the hash a parameter rather than a constant. |
| `HASH-THREADING.md` | Moving ten protocol call sites onto the `Hasher` trait. |

`HASH-RESEARCH.md` is the one worth reading first. Its compliance matrix is a
research result and has not been superseded; a note at the end records what the
fork selected against it.

The other two describe the mechanics. `HASH-THREADING.md` records that P-384
originally selected SHAKE256 at 48 bytes because `hasher_for_order` had two
branches and neither was SHA-384. It now selects SHA-384.

## What the notes are for

Not as documentation of the current system. As evidence for three claims that
appear throughout this repository:

**A claim survives because nothing checks it.** Three documents agreed that no
P-521 crate existed. They were wrong, and the error persisted across revisions
because each was written from the previous one rather than from a source.

**A library constant is a decision, not a fact.** The `p521` crate's
`PointCompression = false` was read as a property of the curve. It selects the
default encoding form. P-521's field prime is 3 mod 4 and compression works.

**Correctness by accident is invisible until the curve changes.** Upstream was
written for one curve, so every hardcoded width was correct. Six defects in this
fork were the same mistake: a width stated as a literal where it should have been
derived.

Each of those cost something real — a false feasibility conclusion, a
serialization width that broke the codebase's own invariant, and six bugs
respectively.