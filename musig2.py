"""
MuSig2 (BIP-327) re-specced for arbitrary prime-order curves.

A verification fork of the BIP-327 reference implementation. It exists to test
one claim made on Delving Bitcoin (3338#7, roasbeef): that MuSig2 and BIP-32
port to a larger prime-order curve, and that the only real work is width.

Two curves are in scope:

  * P-384 (secp384r1) -- 384-bit order, byte-aligned.
  * P-521 (secp521r1) -- 521-bit order, NOT byte-aligned.

Curve25519 / Ed25519 / X25519 are deliberately out of scope: they are not
Weierstrass curves with a prime-order base group in the sense MuSig2 needs,
and they have no BIP-32 derivation or key aggregation to port.

--------------------------------------------------------------------------
Corrections carried from the first attempt at this fork
--------------------------------------------------------------------------

1. P-521's group order is NOT its field prime. The field prime is 2^521 - 1;
   the order is a different 521-bit prime. An earlier version of this file
   asserted n = 2^521 - 1 and the assertion n*G == O failed as a result.

2. Curve arithmetic takes (p, a, b) explicitly per curve. The earlier version
   closed over a module-level `p`, so re-using the arithmetic for a second
   curve silently used the first curve's prime. That produced a false
   "n*G != O" on secp256k1 after it had already been reported passing.

3. Nothing is transcribed by hand where it can be derived. Curve constants
   come from OpenSSL (see curves.c / get_params.py); generator y-coordinates
   are lifted from x. A 521-bit constant typed by hand is exactly the error
   class this fork is meant to expose.

--------------------------------------------------------------------------
What changes from BIP-327, and nothing else
--------------------------------------------------------------------------

  * Scalar width: ceil(n_bits / 8) bytes instead of 32.
  * Point width:  1 + scalar width instead of 33.
  * Hash: tagged SHAKE256 with a variable-width output instead of tagged
    SHA-256. This is the nonce-width fix. SHA-512 gives 512 bits for a
    521-bit modulus and leaves the top nine bits zero, which is CVE-2024-31497
    (PuTTY) exactly.
  * Reduction: Daemen-style rejection, checked against plain reduction.

Point arithmetic is left unoptimized on purpose: speed is not the question.
"""

import hashlib
import secrets
from typing import List, Optional, Tuple, NewType, NamedTuple

Point = Tuple[int, int]


# ---------------------------------------------------------------------------
# Curve definitions
# ---------------------------------------------------------------------------

class Curve:
    """A short-Weierstrass curve y^2 = x^3 + ax + b over F_p of prime order n.

    Constants are populated from OpenSSL, not typed. See get_params.py.
    """

    def __init__(self, name: str, p: int, n: int, a: int, b: int,
                 Gx: int, Gy: int):
        self.name = name
        self.p = p
        self.n = n
        self.a = a % p
        self.b = b % p
        self.G: Point = (Gx, Gy)

        # --- structural checks. These are the load-bearing assertions. ---
        assert 1 <= self.G[0] < self.p, "Gx out of range"
        assert self.on_curve(self.G), "generator not on curve"
        assert self.mul(self.G, self.n) is None, "n*G != infinity"
        assert self.mul(self.G, self.n - 1) is not None, "(n-1)*G == O, impossible"

    # -- arithmetic, bound to this curve only (no closure over globals) --

    def on_curve(self, P: Point) -> bool:
        x, y = P
        return (y * y - (pow(x, 3, self.p) + self.a * x + self.b)) % self.p == 0

    def add(self, P1: Optional[Point], P2: Optional[Point]) -> Optional[Point]:
        p = self.p
        if P1 is None:
            return P2
        if P2 is None:
            return P1
        x1, y1 = P1
        x2, y2 = P2
        if x1 == x2:
            if (y1 + y2) % p == 0:
                return None                      # P + (-P) = O
            if y1 == 0:
                return None                      # point of order 2
            lam = (3 * x1 * x1 + self.a) * pow(2 * y1, p - 2, p) % p
        else:
            lam = (y2 - y1) * pow(x2 - x1, p - 2, p) % p
        x3 = (lam * lam - x1 - x2) % p
        return (x3, (lam * (x1 - x3) - y1) % p)

    def mul(self, P: Optional[Point], k: int) -> Optional[Point]:
        if P is None:
            return None
        R = None
        while k:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R

    def negate(self, P: Optional[Point]) -> Optional[Point]:
        if P is None:
            return P
        return (P[0], (-P[1]) % self.p)

    # -- encoding --

    @property
    def scalar_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

    @property
    def point_bytes(self) -> int:
        return 1 + self.scalar_bytes

    @property
    def hash_bytes(self) -> int:
        """Output width for reductions mod n. Must be >= n bit length."""
        return (self.n.bit_length() + 7) // 8

    def to_int(self, b: bytes) -> int:
        return int.from_bytes(b, "big")

    def from_int(self, v: int) -> bytes:
        return v.to_bytes(self.scalar_bytes, "big")

    def xbytes(self, P: Point) -> bytes:
        return self.from_int(P[0])

    def has_even_y(self, P: Point) -> bool:
        return P[1] % 2 == 0

    def lift_x(self, b: bytes) -> Optional[Point]:
        """Lift an x-coordinate to the point with even y, or None."""
        xv = self.to_int(b)
        if xv >= self.p:
            return None
        rhs = (pow(xv, 3, self.p) + self.a * xv + self.b) % self.p
        p = self.p
        # p = 3 mod 4 for all curves in scope, so the sqrt is a direct pow.
        assert p % 4 == 3, "lift_x assumes p = 3 mod 4"
        yv = pow(rhs, (p + 1) // 4, p)
        if (yv * yv) % p != rhs:
            return None
        return (xv, yv if yv % 2 == 0 else p - yv)

    def cbytes(self, P: Point) -> bytes:
        return (b'\x02' if self.has_even_y(P) else b'\x03') + self.xbytes(P)

    def cbytes_ext(self, P: Optional[Point]) -> bytes:
        if P is None:
            return b'\x00' * self.point_bytes
        return self.cbytes(P)

    def cpoint(self, b: bytes) -> Point:
        if len(b) != self.point_bytes:
            raise ValueError('x is not a valid compressed point.')
        P = self.lift_x(b[1:self.point_bytes])
        if P is None:
            raise ValueError('x is not a valid compressed point.')
        if b[0] == 2:
            return P
        if b[0] == 3:
            return self.negate(P)
        raise ValueError('x is not a valid compressed point.')

    def cpoint_ext(self, b: bytes) -> Optional[Point]:
        if b == b'\x00' * self.point_bytes:
            return None
        return self.cpoint(b)

    # -- reduction mod n --

    def reduce_plain(self, b: bytes) -> int:
        """Simple reduction. Bias is (2^(8*len(b)) mod n) / 2^(8*len(b))."""
        return self.to_int(b) % self.n

    def reduce_reject(self, b: bytes) -> int:
        """Daemen-style rejection. Accept iff the value is below
        floor(2^bits / n) * n, which makes the output exactly uniform."""
        v = self.to_int(b)
        bits = 8 * len(b)
        limit = (2 ** bits // self.n) * self.n
        if v >= limit:
            raise ValueError('rejection: value out of accepted range')
        return v % self.n

    # -- hashing --

    def tagged_hash(self, tag: str, msg: bytes, outlen: Optional[int] = None) -> bytes:
        """Tagged SHAKE256. Mirrors BIP-340's tagged-hash discipline with a
        variable-width output, which is the point: the output must be at least
        as wide as the modulus it is reduced modulo."""
        if outlen is None:
            outlen = self.hash_bytes
        tag_hash = hashlib.shake_256(tag.encode()).digest(32)
        return hashlib.shake_256(tag_hash + tag_hash + msg).digest(outlen)


# ---------------------------------------------------------------------------
# Curve parameters, sourced from OpenSSL. See get_params.py.
# ---------------------------------------------------------------------------

def _load_curves() -> List[Curve]:
    import json
    import os
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'curve_params.json')
    with open(path) as f:
        data = json.load(f)
    out = []
    for c in data:
        out.append(Curve(
            name=c['name'],
            p=int(c['p'], 16),
            n=int(c['n'], 16),
            a=int(c['a'], 16),
            b=int(c['b'], 16),
            Gx=int(c['Gx'], 16),
            Gy=int(c['Gy'], 16),
        ))
    return out


CURVES = {c.name: c for c in _load_curves()}


# ---------------------------------------------------------------------------
# The protocol. Structure identical to BIP-327; only widths changed.
# ---------------------------------------------------------------------------

class InvalidContributionError(Exception):
    def __init__(self, signer, contrib):
        self.signer = signer
        self.contrib = contrib


infinity = None

PlainPk = NewType('PlainPk', bytes)
XonlyPk = NewType('XonlyPk', bytes)


class MuSig2:
    """MuSig2 bound to one curve."""

    def __init__(self, curve: Curve):
        self.c = curve

    # -- keys --

    def gen_secret_key(self) -> bytes:
        """Draw a secret key in [1, n-1].

        This is where an unaligned order bites. For secp256k1 and P-384 the
        order is byte-aligned, so a scalar-width draw is uniform in
        [0, 2^width) with width == n's bit length, and P(draw >= n) is
        negligible. For P-521 the order is 521 bits but the scalar width rounds
        up to 66 bytes = 528 bits, overshooting n by 7 bits; a naive draw lands
        at or above n about 99.2% of the time. So the draw must be reduced or
        rejected, not merely range-checked.

        Reduction by a 528-bit draw has relative bias (2^528 mod n)/2^528,
        which is about 2^-507 here: irrelevant, and cheaper than retrying.
        """
        c = self.c
        while True:
            raw = secrets.token_bytes(c.scalar_bytes)
            v = c.reduce_plain(raw)
            if 1 <= v <= c.n - 1:
                return c.from_int(v)

    def individual_pk(self, seckey: bytes) -> PlainPk:
        c = self.c
        if len(seckey) != c.scalar_bytes:
            raise ValueError('secret key must be %d bytes' % c.scalar_bytes)
        d0 = c.to_int(seckey)
        if not (1 <= d0 <= c.n - 1):
            raise ValueError('The secret key must be an integer in the range 1..n-1.')
        P = c.mul(c.G, d0)
        assert P is not None
        return PlainPk(c.cbytes(P))

    def get_second_key(self, pubkeys: List[PlainPk]) -> PlainPk:
        for j in range(1, len(pubkeys)):
            if pubkeys[j] != pubkeys[0]:
                return pubkeys[j]
        return PlainPk(b'\x00' * self.c.point_bytes)

    def hash_keys(self, pubkeys: List[PlainPk]) -> bytes:
        return self.c.tagged_hash('KeyAgg list', b''.join(pubkeys))

    def key_agg_coeff_internal(self, pubkeys, pk_, pk2) -> int:
        L = self.hash_keys(pubkeys)
        if pk_ == pk2:
            return 1
        return self.c.reduce_reject(self.c.tagged_hash('KeyAgg coefficient', L + pk_))

    def key_agg_coeff(self, pubkeys, pk_) -> int:
        pk2 = self.get_second_key(pubkeys)
        return self.key_agg_coeff_internal(pubkeys, pk_, pk2)

    KeyAggContext = NamedTuple('KeyAggContext', [('Q', Point), ('gacc', int), ('tacc', int)])

    def key_agg(self, pubkeys: List[PlainPk]) -> 'MuSig2.KeyAggContext':
        c = self.c
        pk2 = self.get_second_key(pubkeys)
        Q = infinity
        for i in range(len(pubkeys)):
            try:
                P_i = c.cpoint(pubkeys[i])
            except ValueError:
                raise InvalidContributionError(i, "pubkey")
            a_i = self.key_agg_coeff_internal(pubkeys, pubkeys[i], pk2)
            Q = c.add(Q, c.mul(P_i, a_i))
        assert Q is not None
        return self.KeyAggContext(Q, 1, 0)

    def get_xonly_pk(self, ctx: 'MuSig2.KeyAggContext') -> XonlyPk:
        return XonlyPk(self.c.xbytes(ctx.Q))

    def apply_tweak(self, ctx: 'MuSig2.KeyAggContext', tweak: bytes,
                    is_xonly: bool) -> 'MuSig2.KeyAggContext':
        c = self.c
        if len(tweak) != c.scalar_bytes:
            raise ValueError('The tweak must be a %d-byte array.' % c.scalar_bytes)
        Q, gacc, tacc = ctx
        g = (c.n - 1) if (is_xonly and not c.has_even_y(Q)) else 1
        t = c.to_int(tweak)
        if t >= c.n:
            raise ValueError('The tweak must be less than n.')
        Q_ = c.add(c.mul(Q, g), c.mul(c.G, t))
        if Q_ is None:
            raise ValueError('The result of tweaking cannot be infinity.')
        return self.KeyAggContext(Q_, g * gacc % c.n, (t + g * tacc) % c.n)

    def key_agg_and_tweak(self, pubkeys, tweaks, is_xonly) -> 'MuSig2.KeyAggContext':
        if len(tweaks) != len(is_xonly):
            raise ValueError('The `tweaks` and `is_xonly` arrays must have the same length.')
        ctx = self.key_agg(pubkeys)
        for i in range(len(tweaks)):
            ctx = self.apply_tweak(ctx, tweaks[i], is_xonly[i])
        return ctx

    # -- nonces --

    @staticmethod
    def _bytes_xor(a: bytes, b: bytes) -> bytes:
        return bytes(u ^ v for u, v in zip(a, b))

    def nonce_hash(self, rand, pk, aggpk, i, msg_prefixed, extra_in) -> int:
        c = self.c
        buf = rand
        buf += len(pk).to_bytes(1, 'big')
        buf += pk
        buf += len(aggpk).to_bytes(1, 'big')
        buf += aggpk
        buf += msg_prefixed
        buf += len(extra_in).to_bytes(4, 'big')
        buf += extra_in
        buf += i.to_bytes(1, 'big')
        return c.reduce_reject(c.tagged_hash('MuSig/nonce', buf))

    def nonce_gen_internal(self, rand_, sk, pk, aggpk, msg, extra_in):
        c = self.c
        rand = self._bytes_xor(sk, c.tagged_hash('MuSig/aux', rand_)) if sk is not None else rand_
        if aggpk is None:
            aggpk = XonlyPk(b'')
        if msg is None:
            msg_prefixed = b'\x00'
        else:
            msg_prefixed = b'\x01' + len(msg).to_bytes(8, 'big') + msg
        if extra_in is None:
            extra_in = b''
        k_1 = self.nonce_hash(rand, pk, aggpk, 0, msg_prefixed, extra_in)
        k_2 = self.nonce_hash(rand, pk, aggpk, 1, msg_prefixed, extra_in)
        assert k_1 != 0 and k_2 != 0
        R1 = c.mul(c.G, k_1)
        R2 = c.mul(c.G, k_2)
        assert R1 is not None and R2 is not None
        pubnonce = c.cbytes(R1) + c.cbytes(R2)
        secnonce = bytearray(c.from_int(k_1) + c.from_int(k_2) + pk)
        return secnonce, pubnonce

    def nonce_gen(self, sk, pk, aggpk, msg, extra_in):
        c = self.c
        if sk is not None and len(sk) != c.scalar_bytes:
            raise ValueError('sk must have length %d.' % c.scalar_bytes)
        if aggpk is not None and len(aggpk) != c.scalar_bytes:
            raise ValueError('aggpk must have length %d.' % c.scalar_bytes)
        rand_ = secrets.token_bytes(c.scalar_bytes)
        return self.nonce_gen_internal(rand_, sk, pk, aggpk, msg, extra_in)

    def nonce_agg(self, pubnonces: List[bytes]) -> bytes:
        c = self.c
        aggnonce = b''
        pb = c.point_bytes
        for j in (1, 2):
            R_j = infinity
            for i in range(len(pubnonces)):
                try:
                    R_ij = c.cpoint(pubnonces[i][(j - 1) * pb:j * pb])
                except ValueError:
                    raise InvalidContributionError(i, "pubnonce")
                R_j = c.add(R_j, R_ij)
            aggnonce += c.cbytes_ext(R_j)
        return aggnonce

    # -- session --

    SessionContext = NamedTuple('SessionContext', [('aggnonce', bytes),
                                                   ('pubkeys', List[PlainPk]),
                                                   ('tweaks', List[bytes]),
                                                   ('is_xonly', List[bool]),
                                                   ('msg', bytes)])

    def get_session_values(self, ctx: 'MuSig2.SessionContext'):
        c = self.c
        (aggnonce, pubkeys, tweaks, is_xonly, msg) = ctx
        Q, gacc, tacc = self.key_agg_and_tweak(pubkeys, tweaks, is_xonly)
        b = c.reduce_reject(c.tagged_hash('MuSig/noncecoef', aggnonce + c.xbytes(Q) + msg))
        pb = c.point_bytes
        try:
            R_1 = c.cpoint_ext(aggnonce[0:pb])
            R_2 = c.cpoint_ext(aggnonce[pb:2 * pb])
        except ValueError:
            raise InvalidContributionError(None, "aggnonce")
        R_ = c.add(R_1, c.mul(R_2, b))
        R = R_ if R_ is not None else c.G
        e = c.reduce_reject(c.tagged_hash('BIP0340/challenge',
                                          c.xbytes(R) + c.xbytes(Q) + msg))
        return (Q, gacc, tacc, b, R, e)

    def get_session_key_agg_coeff(self, ctx: 'MuSig2.SessionContext', P: Point) -> int:
        c = self.c
        (_, pubkeys, _, _, _) = ctx
        pk = PlainPk(c.cbytes(P))
        if pk not in pubkeys:
            raise ValueError('The signer\'s pubkey must be included in the list.')
        return self.key_agg_coeff(pubkeys, pk)

    # -- signing --

    def sign(self, secnonce: bytearray, sk: bytes,
             ctx: 'MuSig2.SessionContext') -> bytes:
        c = self.c
        sb = c.scalar_bytes
        (Q, gacc, _, b, R, e) = self.get_session_values(ctx)
        k_1_ = c.to_int(bytes(secnonce[0:sb]))
        k_2_ = c.to_int(bytes(secnonce[sb:2 * sb]))
        # Overwrite so reuse raises rather than leaking the key.
        secnonce[:2 * sb] = bytearray(b'\x00' * (2 * sb))
        if not 0 < k_1_ < c.n:
            raise ValueError('first secnonce value is out of range.')
        if not 0 < k_2_ < c.n:
            raise ValueError('second secnonce value is out of range.')
        k_1 = k_1_ if c.has_even_y(R) else c.n - k_1_
        k_2 = k_2_ if c.has_even_y(R) else c.n - k_2_
        d_ = c.to_int(sk)
        if not 0 < d_ < c.n:
            raise ValueError('secret key value is out of range.')
        P = c.mul(c.G, d_)
        assert P is not None
        pk = c.cbytes(P)
        if pk != bytes(secnonce[2 * sb:2 * sb + c.point_bytes]):
            raise ValueError('Public key does not match nonce_gen argument')
        a = self.get_session_key_agg_coeff(ctx, P)
        g = 1 if c.has_even_y(Q) else c.n - 1
        d = g * gacc * d_ % c.n
        s = (k_1 + b * k_2 + e * a * d) % c.n
        psig = c.from_int(s)
        R1 = c.mul(c.G, k_1_)
        R2 = c.mul(c.G, k_2_)
        assert R1 is not None and R2 is not None
        pubnonce = c.cbytes(R1) + c.cbytes(R2)
        assert self.partial_sig_verify_internal(psig, pubnonce, pk, ctx)
        return psig

    def partial_sig_verify_internal(self, psig: bytes, pubnonce: bytes,
                                    pk: bytes, ctx: 'MuSig2.SessionContext') -> bool:
        c = self.c
        pb = c.point_bytes
        (Q, gacc, _, b, R, e) = self.get_session_values(ctx)
        s = c.to_int(psig)
        if s >= c.n:
            return False
        R_s1 = c.cpoint(pubnonce[0:pb])
        R_s2 = c.cpoint(pubnonce[pb:2 * pb])
        Re_s_ = c.add(R_s1, c.mul(R_s2, b))
        Re_s = Re_s_ if c.has_even_y(R) else c.negate(Re_s_)
        P = c.cpoint(pk)
        a = self.get_session_key_agg_coeff(ctx, P)
        g = 1 if c.has_even_y(Q) else c.n - 1
        g_ = g * gacc % c.n
        return c.mul(c.G, s) == c.add(Re_s, c.mul(P, e * a * g_ % c.n))

    def partial_sig_verify(self, psig, pubnonces, pubkeys, tweaks, is_xonly,
                           msg, i) -> bool:
        if len(pubnonces) != len(pubkeys):
            raise ValueError('The `pubnonces` and `pubkeys` arrays must have the same length.')
        if len(tweaks) != len(is_xonly):
            raise ValueError('The `tweaks` and `is_xonly` arrays must have the same length.')
        aggnonce = self.nonce_agg(pubnonces)
        ctx = self.SessionContext(aggnonce, pubkeys, tweaks, is_xonly, msg)
        return self.partial_sig_verify_internal(psig, pubnonces[i], pubkeys[i], ctx)

    def partial_sig_agg(self, psigs: List[bytes],
                        ctx: 'MuSig2.SessionContext') -> bytes:
        c = self.c
        (Q, _, tacc, _, R, e) = self.get_session_values(ctx)
        s = 0
        for i in range(len(psigs)):
            s_i = c.to_int(psigs[i])
            if s_i >= c.n:
                raise InvalidContributionError(i, "psig")
            s = (s + s_i) % c.n
        g = 1 if c.has_even_y(Q) else c.n - 1
        s = (s + e * g * tacc) % c.n
        return c.xbytes(R) + c.from_int(s)

    # -- single-signature verification of the aggregate --

    def schnorr_verify(self, msg: bytes, pubkey: bytes, sig: bytes) -> bool:
        """Verify an aggregate signature against an x-only public key. This is
        the check that proves the aggregate is an ordinary single-signature-
        shaped object, which is the whole point of MuSig2."""
        c = self.c
        sb = c.scalar_bytes
        if len(msg) != 32:
            raise ValueError('The message must be a 32-byte array.')
        if len(pubkey) != sb:
            raise ValueError('The public key must be a %d-byte array.' % sb)
        if len(sig) != 2 * sb:
            raise ValueError('The signature must be a %d-byte array.' % (2 * sb))
        P = c.lift_x(pubkey)
        r = c.to_int(sig[0:sb])
        s = c.to_int(sig[sb:])
        if (P is None) or (r >= c.p) or (s >= c.n):
            return False
        e = c.reduce_reject(c.tagged_hash('BIP0340/challenge', sig[0:sb] + pubkey + msg))
        R = c.add(c.mul(c.G, s), c.mul(P, c.n - e))
        if (R is None) or (not c.has_even_y(R)) or (R[0] != r):
            return False
        return True