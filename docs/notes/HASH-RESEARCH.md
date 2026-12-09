# Which hash, and who says so

Research into what NIST and OpenSSL actually specify for ECDSA-family digest
choice, and what that means for the musig2 fork.

Checked 8 December 2026 against FIPS 186-5, FIPS 202, FIPS 204, RFC 8692,
RFC 6979 and OpenSSL 3.0.13 (tested directly).

## The rule, verbatim

FIPS 186-5 §6.4:

> When the length of the output of the hash function (or XOF) is greater than
> the bit length of n, then the leftmost n bits of the hash function (or XOF)
> output block shall be used in any calculation using the hash function (or
> XOF) output during the generation or verification of a digital signature.

> A hash function (or XOF) that provides a lower security strength than the
> security strength associated with the bit length of n **ordinarily should
> not** be used since this would reduce the security strength of the digital
> signature process to a level no greater than that provided by the hash
> function (or XOF).

And §6.4.1 step 2:

> If len(n) ≥ hashlen, set E = H. Otherwise, set E equal to the leftmost
> log2(n) bits of H.

Note the wording. The standard *contemplates* `len(n) > hashlen` — it tells you
what to do — and then says you "ordinarily should not." That is a policy
statement, not a prohibition. It is also exactly the PuTTY situation, and it is
why CVE-2024-31497 was possible at all.

## The compliance matrix

Derived from the rule above. "Unreachable" means the top bits of the nonce
range can never be produced.

| curve | hash | digest | verdict |
|---|---|---:|---|
| P-256 | SHA-256 | 256 | compliant, exact fit |
| P-256 | SHA-384 | 384 | compliant, truncate |
| P-256 | SHA-512 | 512 | compliant, truncate |
| P-256 | SHAKE256@any | any | compliant |
| P-384 | SHA-256 | 256 | **128 bits unreachable** |
| P-384 | SHA-384 | 384 | compliant, exact fit |
| P-384 | SHA-512 | 512 | compliant, truncate |
| P-384 | SHAKE256@any | any | compliant |
| P-521 | SHA-256 | 256 | **265 bits unreachable** |
| P-521 | SHA-384 | 384 | **137 bits unreachable** |
| P-521 | SHA-512 | 512 | **9 bits unreachable** |
| P-521 | SHAKE256@any | any | compliant |

The P-521 rows are the important ones. **No fixed-output hash reaches a
521-bit modulus.** SHA-512 is the widest SHA-2 output and it is still nine bits
short.

What the fork selected, against this matrix:

| order | selects | why |
|---|---|---|
| 256 | SHA-256 | exact fit, BIP-327 compatible |
| 384 | SHA-384 | exact fit, the approved pairing |
| 521 | SHAKE256 at 66 | nothing fixed-output reaches 521 bits |

SHA-512 is implemented but never selected for P-521, for the reason above.
`sha512_is_never_selected_for_p521` pins that.

## What the standards fix for SHAKE

Two documents pin the SHAKE output length for ECDSA, and both pin it too low
for P-521:

- **FIPS 186-5 §6.4**: "When SHAKE128 or SHAKE256 is used as an XOF in Sections
  6.4.1 and 6.4.2 below, its output length shall be 256 or 512 bits,
  respectively."
- **RFC 8692 §4.1.2**: "The output length, d, for SHAKE128 or SHAKE256 used in
  ECDSA MUST be 256 or 512 bits, respectively."

So under the standards as written, SHAKE256 with ECDSA means 512 bits. That is
fine for P-256 and P-384. It is not enough for P-521.

A P-521 implementation needs SHAKE256 at a **non-standard output length** —
66 bytes or more — which neither document permits.

## RFC 6979 and the KMAC recommendation

For deterministic ECDSA over SHAKE, RFC 6979's HMAC construction is replaced:

> When ECDSA is used with SHAKE256, it is RECOMMENDED to replace HMAC(K, M) in
> Section 3.2 of [RFC6979] with KMAC256(K, M, hlen, ""), where hlen =
> 8 · ceil(qlen / 8) and qlen is the binary length of the order of the base
> point.

Note `hlen = 8 · ceil(qlen/8)`. For P-521 that is `8 · ceil(521/8)` = **528
bits**, not 512. The IETF draft gets the width right; FIPS 186-5 and RFC 8692
do not, because they fix the length at 512 rather than deriving it.

This is the construction the fork would need, and it exists — in an IETF
recommendation, not in a FIPS.

## OpenSSL enforces nothing

Tested directly against OpenSSL 3.0.13, `ECDSA_sign` with every curve/digest
pairing:

```
P-256  + SHA-256  : accepted, verify OK
P-256  + SHA-384  : accepted, verify OK
P-256  + SHA-512  : accepted, verify OK
P-384  + SHA-256  : accepted, verify OK     <- 128 bits unreachable
P-384  + SHA-384  : accepted, verify OK
P-384  + SHA-512  : accepted, verify OK
P-521  + SHA-256  : accepted, verify OK     <- 265 bits unreachable
P-521  + SHA-384  : accepted, verify OK     <- 137 bits unreachable
P-521  + SHA-512  : accepted, verify OK     <-   9 bits unreachable
```

Every combination is accepted and every signature verifies. OpenSSL does not
check digest width against curve order. The FIPS rule is policy, not an
implementation constraint.

That is the operational finding: **a P-521 implementation paired with a
too-narrow digest will work.** Signatures will verify. Tests will pass. And the
nonce will be drawn from a range that does not cover the modulus — which is
CVE-2024-31497, and nothing in the stack will flag it.

## What this means for the fork

The fork needs a hash whose output is at least as wide as the curve order. The
options, and their standing:

| Option | Width for P-384 | Width for P-521 | Standing |
|---|---:|---:|---|
| SHA-256 | 256 (too narrow) | 256 (too narrow) | FIPS 180 |
| SHA-384 | 384 (exact) | 384 (too narrow) | FIPS 180 |
| SHA-512 | 512 (truncate) | 512 (**too narrow**) | FIPS 180 |
| SHAKE256 @ 512 | 512 (truncate) | 512 (**too narrow**) | FIPS 186-5 / RFC 8692 |
| SHAKE256 @ 528 | 528 | 528 | RFC 6979 KMAC rec., IETF draft |
| SHAKE256 @ arbitrary | any | any | FIPS 202, but non-standard length |

There is no FIPS-approved fixed-output hash that works for P-521. The only
route is a variable-width XOF at a length the standards do not currently
specify for ECDSA.

### For the musig2 fork specifically

`musig2` derives its nonce from a tagged SHA-256, fixed at 32 bytes, with
precomputed tag digests. On secp256k1 that is an exact fit. On P-384 it leaves
128 bits unreachable; on P-521, 265.

Switching to SHAKE256 changes every hash in the protocol — the challenge, the
nonce coefficient, the key aggregation coefficients, the nonce itself. So the
result is not "musig2 on P-384" with a parameter changed. It is a different
scheme that follows the same structure, and it is not compatible with any
existing musig2 signature on any curve.

That is the finding this research supports: **the hash choice is not a
detail.** It is the part that cannot be moved without changing what the scheme
is.

## Sources

- [FIPS 186-5, Digital Signature Standard](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf) — §6.4, §6.4.1
- [FIPS 202, SHA-3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf) — XOF definition
- [FIPS 204, ML-DSA](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) — §3.7, SHAKE256/SHAKE128 usage
- [RFC 8692](https://www.rfc-editor.org/info/rfc8692/) — §4.1.2, SHAKE output length for ECDSA
- [RFC 6979](https://www.rfc-editor.org/info/rfc6979) — deterministic ECDSA
- [draft-irtf-cfrg-det-sigs-with-noise](https://www.ietf.org/archive/id/draft-irtf-cfrg-det-sigs-with-noise-05.html) — KMAC recommendation, `hlen = 8·ceil(qlen/8)`
- [CVE-2024-31497](https://nvd.nist.gov/vuln/detail/CVE-2024-31497) — the PuTTY P-521 nonce bias
- OpenSSL 3.0.13, tested locally via `ECDSA_sign`/`ECDSA_verify`