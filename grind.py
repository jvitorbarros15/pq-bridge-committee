"""Worst-case quorum gas when signers choose their randomness to make verification expensive.

Usage: python grind.py
Falcon: the signer picks the 40-byte salt, and hash-to-point consumes a number of SHAKE256 samples that
        depends on it; each signature here uses the salt, of 2^14 tried, that needs the most samples.
LMS:    the signer picks the randomizer C, and the verifier runs sum(15 - a_i) Winternitz steps over
        the 67 digits of the message hash and checksum; each signature uses the C, of 2^16 tried,
        that needs the most steps.
Same deployment as alternatives.py, on Osaka with the transaction cap and on Amsterdam.
"""
import hashlib
import json
import os
from concurrent.futures import ProcessPoolExecutor

import numpy as np

from alternatives import SCHEMES, Alternatives, key_of, lms, make
from measure import CAP, N, Chain, abi, write
from falcon_signer import Q

ROOTS = [hashlib.sha256(b"grind-%d" % i).digest() for i in range(3)]
POINTS = {"Falcon-512": [21], "Falcon-1024": [21, 25], "LMS W4 h20": [21]}
FALCON_TRIES, LMS_TRIES = 1 << 14, 1 << 16


def samples(n, salt, message):
    raw = np.frombuffer(hashlib.shake_256(salt + message).digest(8 * n), dtype=">u2")
    return int(np.searchsorted(np.cumsum(raw < 5 * Q), n)) + 1


def lms_steps(I, q, C, message):
    n, w, p, ls = lms.LMOTS[3]
    Qh = lms.H(n, I + lms.u32str(q) + lms.u16str(lms.D_MESG) + C + message)
    Qc = Qh + lms.cksm(Qh, n, w, ls)
    return sum(15 - lms.coef(Qc, i, w) for i in range(p))


def sign(job):
    scheme, i, messages = job
    s, out = make(scheme, i), []
    for m in messages:
        seed = hashlib.sha256(b"grind" + bytes([i]) + m).digest()
        if scheme.startswith("Falcon"):
            cands = [hashlib.shake_256(seed + t.to_bytes(4, "big")).digest(40) for t in range(FALCON_TRIES)]
            cost = [samples(s.n, c, m) for c in cands]
            best = max(range(len(cands)), key=cost.__getitem__)
            out.append((s.sign(m, cands[best]), cost[best], sorted(cost)[len(cost) // 2]))
        else:
            cands = [hashlib.sha256(seed + t.to_bytes(4, "big")).digest() for t in range(LMS_TRIES)]
            cost = [lms_steps(s.I, s.q, c, m) for c in cands]
            best = max(range(len(cands)), key=cost.__getitem__)
            ots = lms.lmots_sign(s.ots, s.I, s.q, s.x, m, C=cands[best])
            sig = lms.u32str(s.q) + ots + lms.u32str(s.HEIGHT_20) + b"".join(s.path)
            assert lms.lms_verify(m, sig, s.key)
            out.append((sig, cost[best], sorted(cost)[len(cost) // 2]))
    return out


def main():
    schemes = list(POINTS)
    with ProcessPoolExecutor(6) as pool:
        both = list(pool.map(key_of, [(s, i) for s in SCHEMES for i in range(N)]))
        chains = {"osaka": Chain(8681, True), "amsterdam": Chain(8682, False, "amsterdam")}
        rows = []
        try:
            at = {r: Alternatives(c, {s: [k for k, _ in both[j * N : j * N + N]] for j, s in enumerate(SCHEMES)}) for r, c in chains.items()}
            A = at["osaka"]
            digests = {s: [A.c.call(A.bridge[s], A.sel["digest(bytes32)"] + r) for r in ROOTS] for s in schemes}
            top = 25
            signed = list(pool.map(sign, [(s, i, digests[s]) for s in schemes for i in range(top)]))
            for j, s in enumerate(schemes):
                for k in POINTS[s]:
                    for r, root in enumerate(ROOTS):
                        sigs = [signed[j * top + i][r] for i in range(k)]
                        data = A.sel["submit(bytes32,bytes,bytes)"] + abi(root, ("b", bytes(range(k))), ("b", b"".join(x[0] for x in sigs)))
                        row = {"scheme": s, "k": k, "root": r, "mean_cost_ground": round(sum(x[1] for x in sigs) / k, 1),
                               "mean_cost_median_salt": round(sum(x[2] for x in sigs) / k, 1)}
                        for rules, B in at.items():
                            ok, gas = B.run(s, k, data)
                            row[rules] = gas if ok else "fails"
                        row["headroom_osaka"] = CAP - row["osaka"] if isinstance(row["osaka"], int) else None
                        rows.append(row)
                        print(row, flush=True)
        finally:
            for ch in chains.values():
                ch.proc.kill()
    write("grind.csv", rows)


if __name__ == "__main__":
    main()
