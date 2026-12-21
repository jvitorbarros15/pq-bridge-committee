"""Time to sign one 32-byte digest on one core, in the OpenSSL library that made the test signatures.

Usage: python signing_time.py. Falcon and LMS are not here: OpenSSL 3.5 cannot sign with either.
"""
import ctypes as C
import shutil
import statistics
import time
from pathlib import Path

from measure import write

lib = C.CDLL(str(next(Path(shutil.which("openssl")).parent.glob("libcrypto-3*.dll"))))
P = C.c_void_p
for f in ("EVP_PKEY_Q_keygen", "EVP_MD_CTX_new", "EVP_PKEY_CTX_new", "OpenSSL_version"):
    getattr(lib, f).restype = P


def ok(x):
    assert x == 1
    return x


def signer(name, message):
    if name.startswith("ML-DSA"):
        key, ctx = P(lib.EVP_PKEY_Q_keygen(None, None, name.encode())), P(lib.EVP_MD_CTX_new())
        assert key

        def run(sig, size):
            ok(lib.EVP_DigestSignInit(ctx, None, None, None, key))      # hedged signing, OpenSSL's default
            ok(lib.EVP_DigestSign(ctx, sig, C.byref(size), message, C.c_size_t(32)))
    else:
        key = P(lib.EVP_PKEY_Q_keygen(None, None, b"EC", C.c_char_p(b"secp256k1")))
        assert key
        ctx = P(lib.EVP_PKEY_CTX_new(key, None))

        def run(sig, size):
            ok(lib.EVP_PKEY_sign_init(ctx))
            ok(lib.EVP_PKEY_sign(ctx, sig, C.byref(size), message, C.c_size_t(32)))
    return run


rows = []
for name in ("ECDSA secp256k1", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
    times, sizes = [], set()
    for k in range(5):
        for i in range(1000):
            message, sig, size = (k * 1000 + i).to_bytes(32, "big"), C.create_string_buffer(8192), C.c_size_t(8192)
            if i == 0:
                run = signer(name, message)
            t = time.perf_counter_ns()
            run(sig, size)
            times.append((time.perf_counter_ns() - t) / 1000)
            sizes.add(size.value)
    times.sort()
    rows.append({"scheme": name, "signatures": len(times), "median_us": round(statistics.median(times), 1), "p99_us": round(times[int(len(times) * 0.99)], 1), "max_signature_bytes": max(sizes)})
    print(rows[-1])
write("signing_time.csv", rows)
