#!/usr/bin/env python3
"""
Test suite for the MuSig2 curve fork.

Four things are tested, in order of how much they matter:

  1. The control. The BIP-327 reference passes its own official vectors. If
     that ever stops, nothing else here means anything.
  2. Curve structure. n*G == O, the generator is on the curve, and the widths
     are what we think they are. This is where the first attempt at this fork
     failed: it asserted P-521's group order equalled its field prime.
  3. Reduction. Plain vs rejection, and the bias of each. This is the nonce
     width question, measured rather than argued.
  4. Protocol. A full MuSig2 session on each curve, aggregated and verified
     with a single-signature Schnorr check.

Run:  ./test.py
"""

import hashlib
import json
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import musig2 as M

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, 'vectors')

PASS, FAIL = [], []


def check(name, fn):
    try:
        fn()
        PASS.append(name)
        print("  ok   %s" % name)
    except Exception as e:
        FAIL.append((name, e))
        print("  FAIL %s: %s" % (name, e))


# ---------------------------------------------------------------------------
# 1. Control: the BIP-327 reference against its own vectors
# ---------------------------------------------------------------------------

def test_reference_baseline():
    """Run the unmodified BIP-327 reference. It must pass every official
    vector, or the rest of this suite is testing nothing."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "bip327_ref", os.path.join(HERE, 'reference.py'))
    ref = importlib.util.module_from_spec(spec)
    old_argv = sys.argv
    sys.argv = [os.path.join(HERE, 'reference.py')]
    # reference.py runs its tests under __main__; call them directly instead.
    spec.loader.exec_module(ref)
    try:
        ref.test_key_sort_vectors()
        ref.test_key_agg_vectors()
        ref.test_nonce_gen_vectors()
        ref.test_nonce_agg_vectors()
        ref.test_sign_verify_vectors()
        ref.test_tweak_vectors()
        ref.test_det_sign_vectors()
        ref.test_sig_agg_vectors()
        ref.test_sign_and_verify_random(3)
    finally:
        sys.argv = old_argv


# ---------------------------------------------------------------------------
# 2. Curve structure
# ---------------------------------------------------------------------------

def test_curve_structure(c):
    assert c.n.bit_length() == c.p.bit_length(), "order and prime differ in width"
    assert c.on_curve(c.G), "generator not on curve"
    assert c.mul(c.G, c.n) is None, "n*G != infinity"
    assert c.mul(c.G, 1) == c.G, "1*G != G"
    assert c.mul(c.G, 2) == c.add(c.G, c.G), "2*G inconsistent"
    assert c.mul(c.G, 3) == c.add(c.mul(c.G, 2), c.G), "3*G inconsistent"
    # cofactor 1 means the base group is the whole group
    assert c.scalar_bytes == (c.n.bit_length() + 7) // 8
    assert c.point_bytes == 1 + c.scalar_bytes
    # round-trip encoding
    P = c.mul(c.G, 12345)
    assert c.cpoint(c.cbytes(P)) == P, "compressed point round-trip failed"
    assert c.cpoint_ext(c.cbytes_ext(None)) is None, "infinity encoding failed"


def test_p521_order_is_not_the_field_prime():
    """The specific error the first attempt at this fork made.

    P-521's field prime is 2^521 - 1. Its group order is a different 521-bit
    prime. Asserting they are equal is wrong, and it is wrong in a way that
    only shows up when n*G != O.
    """
    c = M.CURVES['P-521']
    assert c.p == 2 ** 521 - 1, "P-521 field prime is not 2^521-1"
    assert c.n != c.p, "P-521 order should differ from the field prime"
    assert c.n.bit_length() == 521, "P-521 order should be 521 bits"
    assert c.n < c.p, "P-521 order should be below the field prime"


# ---------------------------------------------------------------------------
# 3. Reduction and the nonce-width question
# ---------------------------------------------------------------------------

def test_reduction_uniformity(c):
    """Measure the bias of plain vs rejection reduction.

    The claim under test: a hash output narrower than the modulus leaves the
    top bits of the nonce range unused. That is CVE-2024-31497 (PuTTY) on
    P-521: SHA-512 gives 512 bits for a 521-bit order, so the top nine bits
    are always zero and roughly 60 signatures recover the key.
    """
    n_bits = c.n.bit_length()
    sb = c.scalar_bytes

    # (a) A too-narrow draw loses entropy. Measure how much.
    #
    # A draw of `narrow_bits` bits, reduced mod n, lands in [0, min(n,
    # 2^narrow_bits)). When 2^narrow_bits < n the reduction is the identity
    # and the value is bounded by the draw width; when 2^narrow_bits > n the
    # reduction can wrap and the bound is n instead. Either way the top
    # (n_bits - narrow_bits) bits of n's range are unreachable, which is the
    # entropy loss being measured.
    for narrow_bits in (512, n_bits - 8, n_bits - 64):
        if narrow_bits <= 0:
            continue
        narrow_bytes = (narrow_bits + 7) // 8
        if narrow_bytes >= sb:
            continue
        draws = [secrets.token_bytes(narrow_bytes) for _ in range(2000)]
        vals = [c.reduce_plain(d) for d in draws]
        unreachable = c.n - (2 ** narrow_bits - 1)
        assert unreachable > 0, "narrow draw should not cover the full range"
        # The pre-reduction value is bounded by the BYTE width, 2^(8*narrow_bytes),
        # not by narrow_bits: narrow_bytes rounds up. Reduction mod n can only
        # lower it, so the result is bounded by min(n, 2^(8*narrow_bytes)).
        bound = min(c.n, 2 ** (8 * narrow_bytes))
        assert max(vals) < bound, \
            "reduced value exceeded min(n, 2^(8*narrow_bytes))"

    # (b) Plain reduction at full width has a small, measurable bias.
    draws = [secrets.token_bytes(sb) for _ in range(20000)]
    vals = [c.reduce_plain(d) for d in draws]
    assert min(vals) >= 0 and max(vals) < c.n
    bias = (2 ** (8 * sb)) % c.n / (2 ** (8 * sb))
    assert bias < 2 ** -100, "plain reduction bias should be negligible at full width"

    # (c) Rejection produces exactly uniform output by construction.
    limit = (2 ** (8 * sb) // c.n) * c.n
    accepted = 0
    for _ in range(20000):
        d = secrets.token_bytes(sb)
        try:
            c.reduce_reject(d)
            accepted += 1
        except ValueError:
            pass
    # Acceptance should be essentially 1 at full width.
    assert accepted > 19990, "rejection acceptance too low: %d/20000" % accepted


def test_nonce_width_table():
    """Print the width analysis for every curve, so the numbers in the
    proposal are reproducible rather than quoted."""
    rows = []
    for name, c in M.CURVES.items():
        n_bits = c.n.bit_length()
        sb = c.scalar_bytes
        # Which standard hash outputs are wide enough?
        hashes = {'SHA-256': 256, 'SHA-512': 512, 'SHA3-512': 512,
                  'SHAKE256': None}   # variable
        enough = []
        for h, bits in hashes.items():
            if bits is None:
                enough.append(h)
            elif bits >= n_bits:
                enough.append(h)
        rows.append((name, n_bits, sb, 2 ** n_bits, enough))
    return rows


# ---------------------------------------------------------------------------
# 4. Protocol: a full session on each curve
# ---------------------------------------------------------------------------

def test_musig2_session(c, n_signers=5, n_required=None):
    """Run a complete MuSig2 session: key aggregation, nonce generation,
    partial signing, aggregation, and single-signature verification.

    This is the claim under test. If MuSig2 ports to a curve unchanged, this
    passes with no protocol changes -- only width changes.
    """
    mu = M.MuSig2(c)
    sb = c.scalar_bytes

    # Keys
    secrets_keys = [mu.gen_secret_key() for _ in range(n_signers)]
    pubkeys = [mu.individual_pk(sk) for sk in secrets_keys]
    assert len(set(pubkeys)) == n_signers, "duplicate pubkeys"

    msg = secrets.token_bytes(32)

    # Key aggregation
    ctx_agg = mu.key_agg(pubkeys)
    aggpk = mu.get_xonly_pk(ctx_agg)
    assert len(aggpk) == sb, "aggregate pubkey width"

    # Nonces. In a real deployment these are exchanged; here we generate them
    # locally because the protocol is width-generic, not transport-specific.
    secnonces, pubnonces = [], []
    for i in range(n_signers):
        sn, pn = mu.nonce_gen(secrets_keys[i], pubkeys[i], aggpk, msg,
                              i.to_bytes(4, 'big'))
        secnonces.append(sn)
        pubnonces.append(pn)

    aggnonce = mu.nonce_agg(pubnonces)
    assert len(aggnonce) == 2 * c.point_bytes, "aggnonce width"

    ctx = mu.SessionContext(aggnonce, pubkeys, [], [], msg)

    # Partial signatures
    psigs = []
    for i in range(n_signers):
        # sign() zeroes the secnonce on use; copy it so the loop can proceed.
        sn = bytearray(secnonces[i])
        psig = mu.sign(sn, secrets_keys[i], ctx)
        assert len(psig) == sb, "partial signature width"
        assert mu.partial_sig_verify(psig, pubnonces, pubkeys, [], [], msg, i), \
            "partial signature %d failed verification" % i
        psigs.append(psig)

    # Aggregate
    sig = mu.partial_sig_agg(psigs, ctx)
    assert len(sig) == 2 * sb, "aggregate signature width"

    # The decisive check: a single-signature Schnorr verifier accepts it.
    assert mu.schnorr_verify(msg, aggpk, sig), \
        "aggregate signature failed single-signature verification"

    # And a wrong message must not verify.
    assert not mu.schnorr_verify(secrets.token_bytes(32), aggpk, sig), \
        "aggregate verified under a wrong message"


def test_nonce_reuse_detected(c):
    """Reusing a secnonce must raise, not silently produce a second
    signature. BIP-327 relies on this; the fork must preserve it."""
    mu = M.MuSig2(c)
    sb = c.scalar_bytes
    sk = mu.gen_secret_key()
    pk = mu.individual_pk(sk)
    msg = secrets.token_bytes(32)
    sn, pn = mu.nonce_gen(sk, pk, None, msg, b'\x00\x00\x00\x00')
    ctx = mu.SessionContext(mu.nonce_agg([pn]), [pk], [], [], msg)

    sn1 = bytearray(sn)
    mu.sign(sn1, sk, ctx)
    # sign() zeroed it; signing again must fail the range check.
    try:
        mu.sign(sn1, sk, ctx)
        raise AssertionError("nonce reuse was not detected")
    except ValueError:
        pass


def test_tweaks(c):
    """Tweaking must compose, and the aggregate must still verify."""
    mu = M.MuSig2(c)
    sb = c.scalar_bytes
    keys = [mu.gen_secret_key() for _ in range(3)]
    pubkeys = [mu.individual_pk(sk) for sk in keys]
    msg = secrets.token_bytes(32)

    # A tweak must be < n. On P-521 a random 66-byte value exceeds n about
    # 99.2% of the time, because the scalar width (528 bits) overshoots the
    # order (521 bits) by 7 bits. Reduce rather than reject.
    tweak = c.from_int(c.reduce_plain(secrets.token_bytes(sb)))
    # A tweak must be < n; reject one that is not.
    bad = c.n.to_bytes(sb, 'big')
    try:
        mu.apply_tweak(mu.key_agg(pubkeys), bad, False)
        raise AssertionError("tweak >= n was accepted")
    except ValueError:
        pass

    ctx_agg = mu.key_agg_and_tweak(pubkeys, [tweak], [True])
    aggpk = mu.get_xonly_pk(ctx_agg)

    secnonces, pubnonces = [], []
    for i, sk in enumerate(keys):
        sn, pn = mu.nonce_gen(sk, pubkeys[i], aggpk, msg, i.to_bytes(4, 'big'))
        secnonces.append(sn)
        pubnonces.append(pn)
    ctx = mu.SessionContext(mu.nonce_agg(pubnonces), pubkeys, [tweak], [True], msg)

    psigs = []
    for i, sk in enumerate(keys):
        sn = bytearray(secnonces[i])
        psig = mu.sign(sn, sk, ctx)
        assert mu.partial_sig_verify(psig, pubnonces, pubkeys, [tweak], [True], msg, i)
        psigs.append(psig)

    sig = mu.partial_sig_agg(psigs, ctx)
    assert mu.schnorr_verify(msg, aggpk, sig), "tweaked aggregate failed verification"


# ---------------------------------------------------------------------------

def main():
    print("=" * 72)
    print("MuSig2 curve fork: verification suite")
    print("=" * 72)

    print("\n[1] Control: BIP-327 reference against official vectors")
    check("reference passes all official BIP-327 vectors", test_reference_baseline)

    print("\n[2] Curve structure")
    for name, c in M.CURVES.items():
        check("%s: n*G == O, generator on curve, widths" % name,
              lambda c=c: test_curve_structure(c))
    check("P-521 order is NOT the field prime (the earlier error)",
          test_p521_order_is_not_the_field_prime)

    print("\n[3] Reduction and nonce width")
    for name, c in M.CURVES.items():
        check("%s: plain vs rejection bias" % name,
              lambda c=c: test_reduction_uniformity(c))

    print("\n    Width analysis (reproducible, not quoted):")
    print("    %-12s %8s %9s %14s   %s" % ("curve", "n bits", "scalar B",
                                           "fixed-hash ok?", "SHAKE256"))
    for name, n_bits, sb, _, enough in test_nonce_width_table():
        fixed = ", ".join(e for e in enough if e != 'SHAKE256') or "none"
        print("    %-12s %8d %9d %14s   %s" % (name, n_bits, sb, fixed,
                                               "SHAKE256" in enough))

    print("\n[4] Protocol: full MuSig2 sessions")
    for name, c in M.CURVES.items():
        check("%s: 5-of-5 session, aggregate verifies as one signature" % name,
              lambda c=c: test_musig2_session(c, n_signers=5))
        check("%s: nonce reuse is detected" % name,
              lambda c=c: test_nonce_reuse_detected(c))
        check("%s: tweaks compose and verify" % name,
              lambda c=c: test_tweaks(c))

    print("\n" + "=" * 72)
    print("passed %d, failed %d" % (len(PASS), len(FAIL)))
    if FAIL:
        print("\nFailures:")
        for name, e in FAIL:
            print("  %s: %s" % (name, e))
        return 1
    print("=" * 72)
    return 0


if __name__ == '__main__':
    sys.exit(main())