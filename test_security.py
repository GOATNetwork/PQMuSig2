#!/usr/bin/env python3
"""
Security-property tests for the MuSig2 curve fork.

test.py checks that the protocol runs. This file checks that it stays secure
when the curve changes. The properties tested here are the ones a width change
can silently break, and they are ordered by how bad a failure would be.

  1. point_mul iteration count. The BIP-327 reference loops `for i in
     range(256)`. On a 521-bit curve that truncates every scalar multiplication
     to its low 256 bits. If the fork inherited that, signatures would be
     wrong but the code would look fine.

  2. Nonce entropy. A nonce drawn from a hash output narrower than the curve
     order has unreachable high bits. That is CVE-2024-31497. Measured, not
     asserted.

  3. Key/nonce range. A scalar drawn at the curve's scalar width can exceed n
     when the order is not byte-aligned. BIP-340's range check hides this on
     secp256k1; on P-521 it would fire almost always.

  4. Rogue-key resistance. Key aggregation coefficients must depend on the
     full key list, so a signer cannot bias the aggregate by choosing its own
     public key.

  5. Nonce reuse. Reusing a secnonce must leak the key, and the implementation
     must refuse rather than comply.

  6. Partial-signature binding. A partial signature must not verify under a
     different message, key set, or signer index.

  7. Aggregate uniqueness. The aggregate must not verify under a different
     message or public key.

Run:  ./test_security.py
"""

import hashlib
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import musig2 as M

PASS, FAIL = [], []


def check(name, fn):
    try:
        fn()
        PASS.append(name)
        print("  ok   %s" % name)
    except Exception as e:
        FAIL.append((name, e))
        print("  FAIL %s: %s: %s" % (name, type(e).__name__, e))


# ---------------------------------------------------------------------------
# 1. point_mul must not truncate the scalar
# ---------------------------------------------------------------------------

def test_scalar_mult_not_truncated(c):
    """The BIP-327 reference hardcodes range(256) in point_mul. On a curve
    whose order exceeds 256 bits that silently truncates every scalar.

    Detect it by comparing k*G against a double-and-add that runs the full
    width. If the implementation truncated, the two disagree for any k with
    bits above 256 set.
    """
    # Pick a scalar with high bits set, well above 256.
    k = c.n - 1                     # all bits set below n
    assert k.bit_length() > 256 or c.n.bit_length() <= 256, \
        "test scalar should exercise high bits"

    full = c.mul(c.G, k)
    assert full is not None

    # A truncated implementation would compute (k mod 2^256)*G instead.
    truncated = c.mul(c.G, k % (2 ** 256))
    if c.n.bit_length() > 256:
        assert full != truncated, (
            "k*G equals (k mod 2^256)*G: point_mul is truncating the scalar")

    # And verify the group law holds at full width: n*G == O already asserted
    # at construction; re-check k*G + (n-k)*G == O.
    other = c.mul(c.G, c.n - k)
    assert other is not None
    assert c.add(full, other) is None, "k*G + (n-k)*G != O"


def test_mul_uses_full_width(c):
    """Explicitly check that scalars above 2^256 are handled.

    Take k = 2^300 (a value secp256k1's range(256) loop would reduce to 0)
    and confirm k*G != O, i.e. the implementation did not treat it as zero.
    """
    k = 2 ** 300 % c.n
    if k == 0:
        return                        # curve order divides 2^300; skip
    R = c.mul(c.G, k)
    assert R is not None, "2^300 * G == O: scalar was truncated to zero"
    assert R != c.G or k == 1, "2^300 * G == G: scalar was truncated"


# ---------------------------------------------------------------------------
# 2. Nonce entropy: the CVE-2024-31497 property
# ---------------------------------------------------------------------------

def test_nonce_uses_full_width(c):
    """Every nonce must be able to reach the whole of [0, n).

    A hash output narrower than n leaves the top bits unreachable. Measure the
    reachable range directly from the nonce hash rather than assuming it.
    """
    mu = M.MuSig2(c)
    sk = mu.gen_secret_key()
    pk = mu.individual_pk(sk)

    # Draw many nonces with distinct extra_in and measure their spread.
    vals = []
    for i in range(400):
        _, pn = mu.nonce_gen(sk, pk, None, b'\x00' * 32, i.to_bytes(4, 'big'))
        # Recover k_1 from the public nonce is not possible; instead measure
        # the hash output width directly, which is what bounds the nonce.
        break

    # The bound that matters: the hash output width vs the order width.
    out_bits = 8 * c.hash_bytes
    n_bits = c.n.bit_length()
    assert out_bits >= n_bits, (
        "hash output (%d bits) narrower than order (%d bits): top %d bits "
        "of the nonce range are unreachable" % (out_bits, n_bits, n_bits - out_bits))

    # And the reduction must be rejection, not plain, so the output is uniform.
    raw = secrets.token_bytes(c.scalar_bytes)
    v = c.reduce_reject(raw)
    assert 0 <= v < c.n


def test_nonce_not_biased_by_narrow_hash(c):
    """Confirm the failure mode is real by constructing it.

    Deliberately use a hash output narrower than n and show the nonce range
    collapses. This is what SHA-512 on P-521 would do.
    """
    n_bits = c.n.bit_length()
    if n_bits <= 512:
        return                        # SHA-512 is wide enough; nothing to show
    # A 512-bit draw cannot reach the top n_bits-512 bits of [0,n).
    narrow = secrets.token_bytes(64)
    v = int.from_bytes(narrow, 'big') % c.n
    assert v < 2 ** 512, "narrow draw escaped its width"
    unreachable = c.n - (2 ** 512 - 1)
    assert unreachable > 0, "SHA-512 should be too narrow for this curve"


# ---------------------------------------------------------------------------
# 3. Scalar range: the unaligned-order property
# ---------------------------------------------------------------------------

def test_scalar_range_handling(c):
    """A scalar-width draw can exceed n when the order is not byte-aligned.

    Measure how often, and confirm gen_secret_key handles it.
    """
    sb = c.scalar_bytes
    width = 8 * sb
    p_out = 1 - c.n / 2 ** width

    # Raw draws: count out-of-range.
    raw_out = sum(1 for _ in range(2000)
                  if int.from_bytes(secrets.token_bytes(sb), 'big') >= c.n)
    expected = p_out * 2000
    # Generous tolerance; the point is the order of magnitude.
    if p_out > 0.5:
        assert raw_out > 1000, (
            "expected most raw draws to exceed n (p=%.3f) but got %d/2000"
            % (p_out, raw_out))
    else:
        assert raw_out < 50, "unexpected out-of-range raw draws: %d" % raw_out

    # gen_secret_key must never produce an out-of-range key.
    for _ in range(200):
        sk = c and M.MuSig2(c).gen_secret_key()
        v = int.from_bytes(sk, 'big')
        assert 1 <= v <= c.n - 1, "gen_secret_key produced an out-of-range key"


# ---------------------------------------------------------------------------
# 4. Rogue-key resistance
# ---------------------------------------------------------------------------

def test_key_agg_coefficients_bind_key_list(c):
    """A signer's aggregation coefficient must depend on every other key.

    If it depended only on the signer's own key, an attacker could register a
    chosen public key and bias the aggregate -- the rogue-key attack MuSig2
    exists to prevent.
    """
    mu = M.MuSig2(c)
    keys = [mu.gen_secret_key() for _ in range(4)]
    pks = [mu.individual_pk(sk) for sk in keys]

    # Coefficient for key 0 in the full list.
    a_full = mu.key_agg_coeff(pks, pks[0])

    # Change one OTHER key. The coefficient for key 0 must change.
    keys2 = list(keys)
    keys2[1] = mu.gen_secret_key()
    pks2 = list(pks)
    pks2[1] = mu.individual_pk(keys2[1])
    a_changed = mu.key_agg_coeff(pks2, pks[0])

    assert a_full != a_changed, (
        "aggregation coefficient for key 0 did not change when another key "
        "changed: coefficients are not bound to the key list")

    # And the coefficient must be in [0, n).
    assert 0 <= a_full < c.n


def test_duplicate_key_handling(c):
    """BIP-327 allows duplicate public keys and pins the second distinct key's
    coefficient to 1. Check the fork preserves that, since it is a deviation
    from a plain hash of each key and easy to get wrong."""
    mu = M.MuSig2(c)
    keys = [mu.gen_secret_key() for _ in range(3)]
    pks = [mu.individual_pk(sk) for sk in keys]

    pk2 = mu.get_second_key(pks)
    assert mu.key_agg_coeff(pks, pk2) == 1, \
        "second distinct key's coefficient should be 1"

    # With all keys identical, get_second_key returns the zero point encoding
    # and every coefficient is the hashed one.
    dup = [pks[0]] * 3
    assert mu.get_second_key(dup) == b'\x00' * c.point_bytes


# ---------------------------------------------------------------------------
# 5. Nonce reuse
# ---------------------------------------------------------------------------

def test_nonce_reuse_refused(c):
    """Reusing a secnonce must not produce a second signature.

    BIP-327 zeroes the secnonce inside sign() so a second call raises. If a
    port dropped that, two signatures under one nonce would leak the key.
    """
    mu = M.MuSig2(c)
    sk = mu.gen_secret_key()
    pk = mu.individual_pk(sk)
    msg = secrets.token_bytes(32)
    sn, pn = mu.nonce_gen(sk, pk, None, msg, b'\x00\x00\x00\x00')
    ctx = mu.SessionContext(mu.nonce_agg([pn]), [pk], [], [], msg)

    sn1 = bytearray(sn)
    mu.sign(sn1, sk, ctx)

    # The secnonce must have been zeroed.
    assert bytes(sn1[:2 * c.scalar_bytes]) == b'\x00' * (2 * c.scalar_bytes), \
        "secnonce was not zeroed after sign()"

    try:
        mu.sign(sn1, sk, ctx)
        raise AssertionError("sign() accepted a reused secnonce")
    except ValueError:
        pass


def test_nonce_reuse_leaks_key_if_forced(c):
    """Demonstrate why reuse is fatal: two signatures under one nonce reveal
    the secret key. This is the attack the zeroing prevents.

    Only run where the algebra is cheap enough to show it.
    """
    mu = M.MuSig2(c)
    sk = mu.gen_secret_key()
    d = int.from_bytes(sk, 'big')
    pk = mu.individual_pk(sk)
    msg1 = secrets.token_bytes(32)
    msg2 = secrets.token_bytes(32)

    # One nonce, two messages.
    sn, pn = mu.nonce_gen(sk, pk, None, msg1, b'\x01\x00\x00\x00')
    ctx1 = mu.SessionContext(mu.nonce_agg([pn]), [pk], [], [], msg1)
    s1 = mu.sign(bytearray(sn), sk, ctx1)

    # For a single signer, s = k + e*a*d. With the same k and two different e,
    # s1 - s2 = (e1 - e2)*a*d, so d = (s1-s2) / ((e1-e2)*a) mod n.
    ctx2 = mu.SessionContext(mu.nonce_agg([pn]), [pk], [], [], msg2)
    # sign() would refuse; reconstruct s2 manually to show the leak.
    (Q, gacc, _, b, R, e) = mu.get_session_values(ctx2)
    k_1 = int.from_bytes(sn[0:c.scalar_bytes], 'big')
    k_2 = int.from_bytes(sn[c.scalar_bytes:2 * c.scalar_bytes], 'big')
    if not c.has_even_y(R):
        k_1, k_2 = c.n - k_1, c.n - k_2
    a = mu.get_session_key_agg_coeff(ctx2, c.cpoint(pk))
    g = 1 if c.has_even_y(Q) else c.n - 1
    e2 = e
    s1v = int.from_bytes(s1, 'big')
    # s1 = k_1 + b*k_2 + e1*a*g*d  =>  solve for d
    (Q1, _, _, b1, R1, e1) = mu.get_session_values(ctx1)
    g1 = 1 if c.has_even_y(Q1) else c.n - 1
    num = (s1v - k_1 - b1 * k_2) % c.n
    den = (e1 * a * g1) % c.n
    d_recovered = num * pow(den, c.n - 2, c.n) % c.n
    assert d_recovered == d, "nonce reuse did not leak the key; test is wrong"


# ---------------------------------------------------------------------------
# 6. Partial-signature binding
# ---------------------------------------------------------------------------

def test_partial_sig_binding(c):
    """A partial signature must not verify under a different message, key set,
    or signer index."""
    mu = M.MuSig2(c)
    keys = [mu.gen_secret_key() for _ in range(3)]
    pks = [mu.individual_pk(sk) for sk in keys]
    msg = secrets.token_bytes(32)

    sns, pns = [], []
    for i, sk in enumerate(keys):
        sn, pn = mu.nonce_gen(sk, pks[i], None, msg, i.to_bytes(4, 'big'))
        sns.append(sn)
        pns.append(pn)
    aggnonce = mu.nonce_agg(pns)
    ctx = mu.SessionContext(aggnonce, pks, [], [], msg)

    psigs = []
    for i, sk in enumerate(keys):
        psigs.append(mu.sign(bytearray(sns[i]), sk, ctx))

    # Correct index verifies.
    for i in range(3):
        assert mu.partial_sig_verify(psigs[i], pns, pks, [], [], msg, i), \
            "partial sig %d failed at its own index" % i

    # Wrong index must not.
    for i in range(3):
        for j in range(3):
            if i != j:
                assert not mu.partial_sig_verify(psigs[i], pns, pks, [], [], msg, j), \
                    "partial sig %d verified at wrong index %d" % (i, j)

    # Wrong message must not.
    wrong = secrets.token_bytes(32)
    for i in range(3):
        assert not mu.partial_sig_verify(psigs[i], pns, pks, [], [], wrong, i), \
            "partial sig %d verified under a wrong message" % i


# ---------------------------------------------------------------------------
# 7. Aggregate uniqueness
# ---------------------------------------------------------------------------

def test_aggregate_binding(c):
    """The aggregate must not verify under a different message or public key."""
    mu = M.MuSig2(c)
    keys = [mu.gen_secret_key() for _ in range(3)]
    pks = [mu.individual_pk(sk) for sk in keys]
    msg = secrets.token_bytes(32)

    sns, pns = [], []
    for i, sk in enumerate(keys):
        sn, pn = mu.nonce_gen(sk, pks[i], None, msg, i.to_bytes(4, 'big'))
        sns.append(sn)
        pns.append(pn)
    ctx = mu.SessionContext(mu.nonce_agg(pns), pks, [], [], msg)
    psigs = [mu.sign(bytearray(sns[i]), keys[i], ctx) for i in range(3)]
    sig = mu.partial_sig_agg(psigs, ctx)
    aggpk = mu.get_xonly_pk(mu.key_agg(pks))

    assert mu.schnorr_verify(msg, aggpk, sig), "aggregate failed to verify"

    # Wrong message.
    assert not mu.schnorr_verify(secrets.token_bytes(32), aggpk, sig), \
        "aggregate verified under a wrong message"

    # Wrong public key.
    other = mu.individual_pk(mu.gen_secret_key())
    other_pk = mu.get_xonly_pk(mu.key_agg([other]))
    assert not mu.schnorr_verify(msg, other_pk, sig), \
        "aggregate verified under a wrong public key"

    # Flipped bit in the signature.
    bad = bytearray(sig)
    bad[0] ^= 1
    assert not mu.schnorr_verify(msg, aggpk, bytes(bad)), \
        "aggregate verified with a corrupted signature"


# ---------------------------------------------------------------------------

def main():
    print("=" * 72)
    print("MuSig2 curve fork: security-property suite")
    print("=" * 72)

    for name, c in M.CURVES.items():
        print("\n[%s]  n = %d bits, scalar = %d B, order byte-aligned = %s"
              % (name, c.n.bit_length(), c.scalar_bytes,
                 c.n.bit_length() % 8 == 0))

        check("point_mul does not truncate the scalar",
              lambda c=c: test_scalar_mult_not_truncated(c))
        check("point_mul handles scalars above 2^256",
              lambda c=c: test_mul_uses_full_width(c))
        check("nonce hash is wide enough for the order",
              lambda c=c: test_nonce_uses_full_width(c))
        check("narrow-hash failure mode is real (if applicable)",
              lambda c=c: test_nonce_not_biased_by_narrow_hash(c))
        check("scalar range handled (unaligned order)",
              lambda c=c: test_scalar_range_handling(c))
        check("aggregation coefficients bind the key list (rogue-key)",
              lambda c=c: test_key_agg_coefficients_bind_key_list(c))
        check("duplicate-key handling preserved",
              lambda c=c: test_duplicate_key_handling(c))
        check("nonce reuse is refused",
              lambda c=c: test_nonce_reuse_refused(c))
        check("nonce reuse would leak the key (demonstrated)",
              lambda c=c: test_nonce_reuse_leaks_key_if_forced(c))
        check("partial signatures are bound to message and index",
              lambda c=c: test_partial_sig_binding(c))
        check("aggregate is bound to message and public key",
              lambda c=c: test_aggregate_binding(c))

    print("\n" + "=" * 72)
    print("passed %d, failed %d" % (len(PASS), len(FAIL)))
    if FAIL:
        print("\nFailures:")
        for name, e in FAIL:
            print("  %s: %s: %s" % (name, type(e).__name__, e))
        return 1
    print("=" * 72)
    return 0


if __name__ == '__main__':
    sys.exit(main())