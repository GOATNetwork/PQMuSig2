#!/usr/bin/env python3
"""Reference implementation of the PQMuSig2 wide-curve ciphersuites.

Written from docs/CIPHERSUITES.md with the Python standard library only. It
shares no code with the Rust crate. It checks its RFC 9380 expanders against
the RFC's Appendix K vectors, then writes the suite test vectors that
musig2/tests/suite_vectors.rs checks the crate against.

    python3 -I musig2/reference/suites.py           # self-test, then write vectors
    python3 -I musig2/reference/suites.py --check   # self-test, then compare with the files
"""

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VECTOR_DIR = os.path.join(HERE, "..", "src", "test_vectors")


def i2osp(x, n):
    return x.to_bytes(n, "big")


def os2ip(b):
    return int.from_bytes(b, "big")


def xor(a, b):
    assert len(a) == len(b)
    return bytes(x ^ y for x, y in zip(a, b))


def expand_message_xmd(hash_name, msg, dst, len_in_bytes):
    def h(data):
        return hashlib.new(hash_name, data).digest()

    info = hashlib.new(hash_name)
    b_in_bytes, s_in_bytes = info.digest_size, info.block_size
    ell = -(-len_in_bytes // b_in_bytes)
    assert ell <= 255 and len_in_bytes <= 65535
    if len(dst) > 255:
        dst = h(b"H2C-OVERSIZE-DST-" + dst)
    dst_prime = dst + i2osp(len(dst), 1)
    msg_prime = bytes(s_in_bytes) + msg + i2osp(len_in_bytes, 2) + i2osp(0, 1) + dst_prime
    b0 = h(msg_prime)
    blocks = [h(b0 + i2osp(1, 1) + dst_prime)]
    for i in range(2, ell + 1):
        blocks.append(h(xor(b0, blocks[-1]) + i2osp(i, 1) + dst_prime))
    return b"".join(blocks)[:len_in_bytes]


XOF = {"shake_128": (hashlib.shake_128, 128), "shake_256": (hashlib.shake_256, 256)}


def expand_message_xof(hash_name, msg, dst, len_in_bytes):
    xof, k = XOF[hash_name]
    assert len_in_bytes <= 65535
    if len(dst) > 255:
        dst = xof(b"H2C-OVERSIZE-DST-" + dst).digest(-(-2 * k // 8))
    dst_prime = dst + i2osp(len(dst), 1)
    return xof(msg + i2osp(len_in_bytes, 2) + dst_prime).digest(len_in_bytes)


RFC9380_HASHES = {
    "Sha256": (expand_message_xmd, "sha256"),
    "Sha512": (expand_message_xmd, "sha512"),
    "Shake128": (expand_message_xof, "shake_128"),
    "Shake256": (expand_message_xof, "shake_256"),
}


def self_test_rfc9380():
    with open(os.path.join(HERE, "rfc9380_expand_vectors.json")) as f:
        vectors = json.load(f)["vectors"]
    for v in vectors:
        expand, name = RFC9380_HASHES[v["hash"]]
        got = expand(name, v["msg"].encode(), v["dst"].encode(), v["len_in_bytes"])
        assert got.hex() == v["uniform_bytes"], (v["hash"], v["dst"], v["msg"][:16], v["len_in_bytes"])
    return len(vectors)


def is_probable_prime(n):
    if n < 2:
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


class Curve:
    def __init__(self, name, p, n, b, gx, gy, width):
        self.name, self.p, self.n, self.b, self.width = name, p, n, b, width
        self.a = p - 3
        self.G = (gx, gy)
        assert p % 4 == 3 and n.bit_length() == p.bit_length()
        assert is_probable_prime(p) and is_probable_prime(n)
        assert self.on_curve(self.G)
        assert self.mul(n, self.G) is None
        assert (n.bit_length() + 7) // 8 == width

    def on_curve(self, P):
        x, y = P
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def add(self, P, Q):
        p = self.p
        if P is None:
            return Q
        if Q is None:
            return P
        if P[0] == Q[0]:
            if (P[1] + Q[1]) % p == 0:
                return None
            lam = (3 * P[0] * P[0] + self.a) * pow(2 * P[1], -1, p) % p
        else:
            lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
        x = (lam * lam - P[0] - Q[0]) % p
        return (x, (lam * (P[0] - x) - P[1]) % p)

    def neg(self, P):
        return None if P is None else (P[0], (-P[1]) % self.p)

    def mul(self, k, P):
        R = None
        for bit in bin(k)[2:]:
            R = self.add(R, R)
            if bit == "1":
                R = self.add(R, P)
        return R

    def base(self, k):
        return self.mul(k % self.n, self.G)

    def has_even_y(self, P):
        return P[1] % 2 == 0

    def xbytes(self, P):
        return i2osp(P[0], self.width)

    def cbytes(self, P):
        return i2osp(2 + (P[1] & 1), 1) + self.xbytes(P)

    def cbytes_ext(self, P):
        return bytes(self.width + 1) if P is None else self.cbytes(P)

    def sbytes(self, s):
        return i2osp(s, self.width)

    def lift_x(self, x):
        p = self.p
        y_sq = (pow(x, 3, p) + self.a * x + self.b) % p
        y = pow(y_sq, (p + 1) // 4, p)
        assert y * y % p == y_sq
        return (x, y if y % 2 == 0 else p - y)

    def cpoint(self, b):
        assert len(b) == self.width + 1 and b[0] in (2, 3)
        x, y = self.lift_x(os2ip(b[1:]))
        return (x, y if (y & 1) == b[0] - 2 else self.p - y)

    def cpoint_ext(self, b):
        return None if b == bytes(self.width + 1) else self.cpoint(b)


P384 = Curve(
    "P-384",
    p=2**384 - 2**128 - 2**96 + 2**32 - 1,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    b=0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
    width=48,
)

P521 = Curve(
    "P-521",
    p=2**521 - 1,
    n=0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
    b=0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
    gx=0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
    gy=0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
    width=66,
)

TAGS = [
    "KeyAgg list",
    "KeyAgg coefficient",
    "MuSig/aux",
    "MuSig/nonce",
    "MuSig/noncecoef",
    "BIP0340/aux",
    "BIP0340/nonce",
    "BIP0340/challenge",
]


class Suite:
    def __init__(self, suite_id, curve, expand, hash_name, k):
        self.id, self.curve, self.expand, self.hash_name, self.k = suite_id, curve, expand, hash_name, k
        self.L = -(-(curve.n.bit_length() + k) // 8)

    def dst(self, tag):
        return self.id.encode() + b"/" + tag.encode()

    def hash_bytes(self, tag, msg):
        return self.expand(self.hash_name, msg, self.dst(tag), self.curve.width)

    def hash_scalar(self, tag, msg):
        return os2ip(self.expand(self.hash_name, msg, self.dst(tag), self.L)) % self.curve.n


SUITES = [
    Suite("PQMuSig2-P384-SHA384-v0", P384, expand_message_xmd, "sha384", 192),
    Suite("PQMuSig2-P521-SHAKE256-v0", P521, expand_message_xof, "shake_256", 256),
]


class MuSig2:
    def __init__(self, suite):
        self.s, self.c = suite, suite.curve

    def key_agg(self, pubkeys):
        c = self.c
        list_hash = self.s.hash_bytes("KeyAgg list", b"".join(pubkeys))
        pk2 = next((pk for pk in pubkeys[1:] if pk != pubkeys[0]), None)
        coeffs = [
            1 if pk == pk2 else self.s.hash_scalar("KeyAgg coefficient", list_hash + pk)
            for pk in pubkeys
        ]
        Q = None
        for pk, a in zip(pubkeys, coeffs):
            Q = c.add(Q, c.mul(a, c.cpoint(pk)))
        assert Q is not None
        return {"Q": Q, "gacc": 1, "tacc": 0, "list_hash": list_hash, "coeffs": coeffs, "pubkeys": pubkeys}

    def apply_tweak(self, ctx, tweak, is_xonly):
        c, n = self.c, self.c.n
        assert tweak < n
        g = n - 1 if is_xonly and not c.has_even_y(ctx["Q"]) else 1
        Q = c.add(c.mul(g, ctx["Q"]), c.base(tweak))
        assert Q is not None
        return dict(ctx, Q=Q, gacc=g * ctx["gacc"] % n, tacc=(tweak + g * ctx["tacc"]) % n)

    def nonce_gen(self, rand_, sk, pk, aggpk, msg, extra_in):
        c = self.c
        assert len(rand_) == c.width
        rand = xor(sk, self.s.hash_bytes("MuSig/aux", rand_)) if sk is not None else rand_
        aggpk_part = b"\x00" if aggpk is None else i2osp(len(aggpk), 1) + aggpk
        msg_part = b"\x00" if msg is None else b"\x01" + i2osp(len(msg), 8) + msg
        extra = b"" if extra_in is None else extra_in
        nonce_input = rand + i2osp(len(pk), 1) + pk + aggpk_part + msg_part + i2osp(len(extra), 4) + extra
        ks = []
        for i in range(2):
            k = self.s.hash_scalar("MuSig/nonce", nonce_input + i2osp(i, 1))
            ks.append(k if k != 0 else 1)
        secnonce = c.sbytes(ks[0]) + c.sbytes(ks[1]) + pk
        pubnonce = c.cbytes(c.base(ks[0])) + c.cbytes(c.base(ks[1]))
        return secnonce, pubnonce

    def nonce_agg(self, pubnonces):
        c, w = self.c, self.c.width + 1
        out = b""
        for j in range(2):
            R = None
            for pn in pubnonces:
                R = c.add(R, c.cpoint(pn[j * w:(j + 1) * w]))
            out += c.cbytes_ext(R)
        return out

    def session(self, ctx, aggnonce, msg):
        c, w = self.c, self.c.width + 1
        Q = ctx["Q"]
        b = self.s.hash_scalar("MuSig/noncecoef", aggnonce + c.xbytes(Q) + msg)
        R1, R2 = c.cpoint_ext(aggnonce[:w]), c.cpoint_ext(aggnonce[w:])
        R = c.add(R1, c.mul(b, R2) if R2 is not None else None)
        if R is None:
            R = c.G
        e = self.s.hash_scalar("BIP0340/challenge", c.xbytes(R) + c.xbytes(Q) + msg)
        return b, R, e

    def sign(self, ctx, secnonce, sk, aggnonce, msg):
        c, n, w = self.c, self.c.n, self.c.width
        k1, k2 = os2ip(secnonce[:w]), os2ip(secnonce[w:2 * w])
        b, R, e = self.session(ctx, aggnonce, msg)
        if not c.has_even_y(R):
            k1, k2 = n - k1, n - k2
        d_ = os2ip(sk)
        pk = c.cbytes(c.base(d_))
        assert secnonce[2 * w:] == pk
        a = ctx["coeffs"][ctx["pubkeys"].index(pk)]
        g = 1 if c.has_even_y(ctx["Q"]) else n - 1
        d = g * ctx["gacc"] * d_ % n
        return c.sbytes((k1 + b * k2 + e * a * d) % n)

    def partial_sig_agg(self, ctx, aggnonce, msg, psigs):
        c, n = self.c, self.c.n
        _, R, e = self.session(ctx, aggnonce, msg)
        g = 1 if c.has_even_y(ctx["Q"]) else n - 1
        s = (sum(os2ip(p) for p in psigs) + e * g * ctx["tacc"]) % n
        return c.xbytes(R) + c.sbytes(s)

    def sign_solo(self, sk, msg, aux):
        c, n = self.c, self.c.n
        d0 = os2ip(sk)
        P = c.base(d0)
        d = d0 if c.has_even_y(P) else n - d0
        t = xor(self.s.hash_bytes("BIP0340/aux", aux), c.sbytes(d))
        k0 = self.s.hash_scalar("BIP0340/nonce", t + c.xbytes(P) + msg)
        if k0 == 0:
            k0 = 1
        R = c.base(k0)
        k = k0 if c.has_even_y(R) else n - k0
        e = self.s.hash_scalar("BIP0340/challenge", c.xbytes(R) + c.xbytes(P) + msg)
        return c.xbytes(R) + c.sbytes((k + e * d) % n)

    def verify(self, xonly_pk, msg, sig):
        c, n, w = self.c, self.c.n, self.c.width
        P = c.lift_x(os2ip(xonly_pk))
        r, s = os2ip(sig[:w]), os2ip(sig[w:])
        if r >= c.p or s >= n:
            return False
        e = self.s.hash_scalar("BIP0340/challenge", sig[:w] + xonly_pk + msg)
        R = c.add(c.base(s), c.neg(c.mul(e, P)))
        return R is not None and c.has_even_y(R) and R[0] == r


def det_bytes(label, n):
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(b"PQMuSig2 suite vectors/" + label.encode() + i2osp(i, 4)).digest()
        i += 1
    return out[:n]


def det_scalar(curve, label):
    return os2ip(det_bytes(label, curve.width + 16)) % (curve.n - 1) + 1


def generate(suite):
    c, m = suite.curve, MuSig2(suite)
    hexs = lambda b: b.hex().upper()
    w = c.width

    hash_msgs = [b"", b"abc", det_bytes("hash/long", 300)]
    hash_tests = []
    for tag in TAGS:
        for msg in hash_msgs:
            hash_tests.append({
                "tag": tag,
                "msg": hexs(msg),
                "bytes": hexs(suite.hash_bytes(tag, msg)),
                "scalar": hexs(c.sbytes(suite.hash_scalar(tag, msg))),
            })

    sks = [det_scalar(c, "sk/%d" % i) for i in range(3)]
    pubkeys = [c.cbytes(c.base(sk)) for sk in sks]
    key_agg_cases = []
    for idx in ([0, 1, 2], [2, 1, 0], [0, 0, 0], [0, 0, 1, 1]):
        ctx = m.key_agg([pubkeys[i] for i in idx])
        key_agg_cases.append({
            "key_indices": idx,
            "list_hash": hexs(ctx["list_hash"]),
            "coefficients": [hexs(c.sbytes(a)) for a in ctx["coeffs"]],
            "expected": hexs(c.cbytes(ctx["Q"])),
        })

    ctx0 = m.key_agg(pubkeys)
    aggpk0 = c.xbytes(ctx0["Q"])
    nonce_cases = []
    for rand_, sk, pk, aggpk, msg, extra in [
        (det_bytes("rand/0", w), c.sbytes(sks[0]), pubkeys[0], aggpk0, det_bytes("msg/0", 32), det_bytes("extra/0", 32)),
        (det_bytes("rand/1", w), c.sbytes(sks[1]), pubkeys[1], aggpk0, b"", None),
        (det_bytes("rand/2", w), None, pubkeys[2], None, None, None),
        (det_bytes("rand/3", w), c.sbytes(sks[2]), pubkeys[2], None, det_bytes("msg/3", 77), None),
    ]:
        secnonce, pubnonce = m.nonce_gen(rand_, sk, pk, aggpk, msg, extra)
        nonce_cases.append({
            "rand_": hexs(rand_),
            "sk": None if sk is None else hexs(sk),
            "pk": hexs(pk),
            "aggpk": None if aggpk is None else hexs(aggpk),
            "msg": None if msg is None else hexs(msg),
            "extra_in": None if extra is None else hexs(extra),
            "expected_secnonce": hexs(secnonce),
            "expected_pubnonce": hexs(pubnonce),
        })

    sign_cases = []
    for label, signers, msg, tweaks in [
        ("three signers", [0, 1, 2], det_bytes("sign/msg/0", 32), []),
        ("two signers, empty message", [1, 0], b"", []),
        ("three signers, plain then x-only tweak", [2, 0, 1], det_bytes("sign/msg/2", 100),
         [(det_scalar(c, "tweak/0"), False), (det_scalar(c, "tweak/1"), True)]),
        ("one signer, x-only tweak", [1], det_bytes("sign/msg/3", 32), [(det_scalar(c, "tweak/2"), True)]),
    ]:
        pks = [pubkeys[i] for i in signers]
        ctx = m.key_agg(pks)
        for t, xo in tweaks:
            ctx = m.apply_tweak(ctx, t, xo)
        aggpk = c.xbytes(ctx["Q"])
        rands = [det_bytes("sign/%s/rand/%d" % (label, i), w) for i in range(len(signers))]
        nonces = [m.nonce_gen(r, c.sbytes(sks[i]), pubkeys[i], aggpk, msg, None) for r, i in zip(rands, signers)]
        aggnonce = m.nonce_agg([pn for _, pn in nonces])
        b, R, e = m.session(ctx, aggnonce, msg)
        psigs = [m.sign(ctx, sn, c.sbytes(sks[i]), aggnonce, msg) for (sn, _), i in zip(nonces, signers)]
        sig = m.partial_sig_agg(ctx, aggnonce, msg, psigs)
        assert m.verify(aggpk, msg, sig)
        sign_cases.append({
            "comment": label,
            "signer_indices": signers,
            "tweaks": [hexs(c.sbytes(t)) for t, _ in tweaks],
            "is_xonly": [xo for _, xo in tweaks],
            "msg": hexs(msg),
            "rand_": [hexs(r) for r in rands],
            "aggpk": hexs(aggpk),
            "pubnonces": [hexs(pn) for _, pn in nonces],
            "aggnonce": hexs(aggnonce),
            "b": hexs(c.sbytes(b)),
            "final_nonce": hexs(c.xbytes(R)),
            "e": hexs(c.sbytes(e)),
            "partial_sigs": [hexs(p) for p in psigs],
            "expected": hexs(sig),
        })

    solo_cases = []
    for i, msg in enumerate([det_bytes("solo/msg/0", 32), b"", det_bytes("solo/msg/2", 200)]):
        sk = sks[i]
        aux = det_bytes("solo/aux/%d" % i, w)
        sig = m.sign_solo(c.sbytes(sk), msg, aux)
        pk = c.xbytes(c.base(sk))
        assert m.verify(pk, msg, sig)
        solo_cases.append({"sk": hexs(c.sbytes(sk)), "pk": hexs(pk), "aux_rand": hexs(aux), "msg": hexs(msg), "expected": hexs(sig)})

    return {
        "suite": suite.id,
        "curve": c.name,
        "scalar_hash_len": suite.L,
        "generator": "musig2/reference/suites.py",
        "dsts": {tag: hexs(suite.dst(tag)) for tag in TAGS},
        "hash": hash_tests,
        "sk": [hexs(c.sbytes(sk)) for sk in sks],
        "pubkeys": [hexs(pk) for pk in pubkeys],
        "key_agg": key_agg_cases,
        "nonce_gen": nonce_cases,
        "sign": sign_cases,
        "sign_solo": solo_cases,
    }


def vector_path(suite):
    return os.path.join(VECTOR_DIR, "suite_%s_vectors.json" % suite.curve.name.replace("-", "").lower())


def main(argv):
    check = "--check" in argv
    print("RFC 9380 Appendix K: %d expand_message vectors pass" % self_test_rfc9380())
    status = 0
    for suite in SUITES:
        text = json.dumps(generate(suite), indent=2) + "\n"
        path = vector_path(suite)
        if check:
            with open(path) as f:
                same = f.read() == text
            print("%s: %s" % (os.path.relpath(path), "matches" if same else "DIFFERS"))
            status |= not same
        else:
            with open(path, "w") as f:
                f.write(text)
            print("wrote %s (L = %d)" % (os.path.relpath(path), suite.L))
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
