"""Falcon keys and signatures for ZKNOX's verifiers.

Key generation and the Gaussian sampler come from the pinned ETHFALCON Python reference; the
rest is short enough to write here. For benchmarks only: Python floats, no side-channel care.
"""
import hashlib
import importlib.util
import json
import sys
import types
from math import sqrt
from pathlib import Path

import numpy as np

TOOLS = Path(__file__).resolve().parent / "tools"
REPO = TOOLS / "src/falcon8"
CACHE = TOOLS / "build/falcon-keys"
Q = 12289
PARAMS = {512: (165.7366171829776, 1.2778336969128337, 34034726, 666), 1024: (168.38857144654395, 1.298280334344292, 70265242, 1280)}


def _matrix(n):
    """Evaluation at the odd powers of a primitive 2n-th root, and its inverse."""
    psi, e = pow(7, 1024 // n, Q), np.outer(2 * np.arange(n) + 1, np.arange(n)) % (2 * n)
    powers = np.array([pow(psi, i, Q) for i in range(2 * n)], dtype=np.int64)
    return powers[e], (powers[-e % (2 * n)] * pow(n, -1, Q) % Q).T


class _NTT:
    def __init__(self, q):
        assert q == Q

    def ntt(self, f):
        return (_matrix(len(f))[0] @ (np.array(f, dtype=np.int64) % Q) % Q).tolist()


# the reference imports a separate NTT package, used here only to test that f is invertible
for name in ("polyntt", "polyntt.ntt_recursive", "polyntt.ntt_iterative", "polyntt.poly"):
    sys.modules[name] = types.ModuleType(name)
sys.modules["polyntt.ntt_recursive"].NTTRecursive = type("NTTRecursive", (), {})
sys.modules["polyntt.ntt_iterative"].NTTIterative = _NTT
sys.modules["polyntt.poly"].Poly = None
sys.path.append(str(REPO / "pythonref"))

from encoding import compress  # noqa: E402
from fft import add_fft, fft, ifft, mul_fft, neg, sub  # noqa: E402
from ffsampling import ffldl_fft, ffsampling_fft, gram  # noqa: E402
from ntrugen import ntru_gen  # noqa: E402

_spec = importlib.util.spec_from_file_location("falcon_sched", REPO / "pythonref/sched.py")
_sched = importlib.util.module_from_spec(_spec)     # the name sched belongs to the standard library
_spec.loader.exec_module(_sched)
SCHED = {n: _sched.Sched(n) for n in PARAMS}


class Stream:
    def __init__(self, seed):
        self.seed, self.block, self.buf, self.at = seed, 0, b"", 0

    def __call__(self, n):
        if self.at + n > len(self.buf):
            self.buf = self.buf[self.at :] + hashlib.shake_256(self.seed + self.block.to_bytes(8, "big")).digest(1 << 16)
            self.block, self.at = self.block + 1, 0
        self.at += n
        return self.buf[self.at - n : self.at]


def _words(fields):
    return b"".join(sum(int(x) << (16 * i) for i, x in enumerate(fields[j : j + 16])).to_bytes(32, "big") for j in range(0, len(fields), 16))


def onchain_key(h):
    """The first layers of the NTT of h, interleaved the way the eight-lane verifiers read them."""
    n, a = len(h), [int(x) for x in h]
    t, m = n // 2, 1
    while m < n // 8:
        for i in range(m):
            z = SCHED[n].FW[m + i]
            for j in range(2 * i * t, 2 * i * t + t):
                u, v = a[j], a[j + t] * z % Q
                a[j], a[j + t] = (u + v) % Q, (u - v) % Q
        t, m = t // 2, m * 2
    return _words([a[16 * u + 8 * s + j] for u in range(n // 16) for j in range(8) for s in (0, 1)])


def _normalize(tree, sigma):
    if len(tree) == 3:
        _normalize(tree[1], sigma)
        _normalize(tree[2], sigma)
    else:
        tree[0], tree[1] = sigma / sqrt(tree[0].real), 0


def hash_to_point(n, salt, message):
    out, raw = [], hashlib.shake_256(salt + message).digest(8 * n)
    for i in range(0, len(raw), 2):
        x = raw[i] << 8 | raw[i + 1]
        if x < 5 * Q:
            out.append(x % Q)
    assert len(out) >= n
    return out[:n]


def standard(packed, n):
    """The compressed NIST form of a packed signature: header, salt, padded s2. Needs no secret."""
    words = [int.from_bytes(packed[j : j + 32], "big") for j in range(40, len(packed), 32)]
    s2 = [w >> (16 * i) & 0xFFFF for w in words for i in range(16)]
    length = PARAMS[n][3]
    return bytes([0x30 + n.bit_length() - 1]) + packed[:40] + compress([x - Q if x > Q // 2 else x for x in s2], length - 41)


class FalconSigner:
    def __init__(self, n, seed):
        self.n, self.seed = n, seed
        CACHE.mkdir(parents=True, exist_ok=True)
        path = CACHE / f"{n}-{seed.hex()[:16]}.json"
        if not path.exists():
            path.write_text(json.dumps(ntru_gen(n, ntt=_NTT, randombytes=Stream(b"key" + seed), logn=n.bit_length() - 1)))
        f, g, F, G = json.loads(path.read_text())
        ev, inv = _matrix(n)
        fe, ge = (ev @ (np.array(x) % Q) % Q for x in (f, g))
        self.h = (inv @ (ge * np.array([pow(int(x), -1, Q) for x in fe]) % Q) % Q).tolist()
        self.key = onchain_key(self.h)
        self.basis = [[g, neg(f)], [G, neg(F)]]
        self.tree = None

    def sign(self, message, salt=None):
        sigma, sigmin, bound, length = PARAMS[self.n]
        if self.tree is None:
            self.basis_fft = [[fft(x) for x in row] for row in self.basis]
            self.tree = ffldl_fft([[fft(x) for x in row] for row in gram(self.basis)])
            _normalize(self.tree, sigma)
        rng = Stream(b"sign" + self.seed + message)
        drawn = rng(40)
        salt = drawn if salt is None else salt
        point = hash_to_point(self.n, salt, message)
        (a, b), (c, d) = self.basis_fft
        p = fft(point)
        target = [[x * y / Q for x, y in zip(p, d)], [-x * y / Q for x, y in zip(p, b)]]
        while True:
            z = ffsampling_fft(target, self.tree, sigmin, rng)
            v = [[round(x) for x in ifft(add_fft(mul_fft(z[0], r), mul_fft(z[1], s)))] for r, s in ((a, c), (b, d))]
            s1, s2 = sub(point, v[0]), neg(v[1])
            if sum(x * x for x in s1 + s2) <= bound and compress(s2, length - 41) is not False:
                return salt + _words([x % Q for x in s2])
