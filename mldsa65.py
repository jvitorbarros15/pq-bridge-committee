"""ML-DSA keys and signatures from OpenSSL 3.5, plus the expanded key ZKNOX reads."""
import hashlib
import subprocess
import tempfile
from pathlib import Path

Q, N, D = 8380417, 256, 13


def _brv8(i):
    return int(f"{i:08b}"[::-1], 2)


ZETAS = [pow(1753, _brv8(i), Q) for i in range(N)]


def ntt(a):
    a, m, length = list(a), 0, 128
    while length:
        for start in range(0, N, 2 * length):
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * a[j + length] % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        length //= 2
    return a


def _uniform(seed):
    raw, out = hashlib.shake_128(seed).digest(168 * 8), []
    for i in range(0, len(raw), 3):
        v = raw[i] | raw[i + 1] << 8 | (raw[i + 2] & 0x7F) << 16
        if v < Q:
            out.append(v)
            if len(out) == N:
                return out
    raise RuntimeError("rejection sampling ran out of bytes")


def _poly(p):
    words = [sum(p[8 * m + f] << (32 * f) for f in range(8)) for m in range(32)]
    return b"".join(w.to_bytes(32, "big") for w in [32, *words])


def expand(pk):
    """A_hat, NTT(t1 * 2^13), tr. For ML-DSA-65: 30 + 6 polynomials, 38,112 bytes."""
    k, l = {1312: (4, 4), 1952: (6, 5), 2592: (8, 7)}[len(pk)]
    out = [_poly(_uniform(pk[:32] + bytes([j, i]))) for i in range(k) for j in range(l)]
    for i in range(k):
        bits = int.from_bytes(pk[32 + 320 * i : 352 + 320 * i], "little")
        out.append(_poly(ntt([(bits >> (10 * c) & 1023) << D for c in range(N)])))
    return b"".join(out) + (64).to_bytes(32, "big") + hashlib.shake_256(pk).digest(64)


def _run(*args, **kw):
    return subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, **kw).stdout


class Signer:
    SIZES = {"ML-DSA-44": (1312, 2420), "ML-DSA-65": (1952, 3309), "ML-DSA-87": (2592, 4627)}

    def __init__(self, seed, folder, name="ML-DSA-65"):
        self.pem, (pk_size, self.sig_size) = Path(folder) / f"{name}-{seed.hex()[:16]}.pem", self.SIZES[name]
        _run("genpkey", "-algorithm", name, "-pkeyopt", f"hexseed:{seed.hex()}", "-out", self.pem)
        self.pk = _run("pkey", "-in", self.pem, "-pubout", "-outform", "DER")[-pk_size:]

    def sign(self, message):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "m"
            f.write_bytes(message)
            sig = _run("pkeyutl", "-sign", "-rawin", "-inkey", self.pem, "-in", f, "-pkeyopt", "deterministic:1")
        assert len(sig) == self.sig_size
        return sig
