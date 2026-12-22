"""Gas spread over roots, a gas breakdown, and an ML-DSA-87 quorum split over two transactions.

Usage: python variance.py
Same deployment as alternatives.py, on Osaka with the transaction cap and on Amsterdam.
spread: 10 random roots per scheme at 21 signatures (ML-DSA-87 at 18, its largest k under the cap;
        Falcon-1024 also at 25, its largest).
breakdown: one quorum per scheme traced with Anvil's call tracer. External calls are the gas of the
        calls the bridge makes: the verifier, or for LMS, which verifies inside the bridge, SHA-256.
contribute: ML-DSA-87 at 21 signatures as 11 + 10 through contribute().
"""
import hashlib
import json
import statistics
import time
from concurrent.futures import ProcessPoolExecutor

from alternatives import SCHEMES, Alternatives, key_of, sign
from measure import CAP, N, SENDER, Chain, abi, calldata_cost, word, write

ROOTS = [hashlib.sha256(b"variance-%d" % i).digest() for i in range(10)]
POINTS = {s: [21] for s in SCHEMES} | {"ML-DSA-87": [18], "Falcon-1024": [21, 25]}


def traced(c, to, data):
    h = c.rpc("eth_sendTransaction", {"from": SENDER, "to": to, "data": "0x" + data.hex(), "gas": hex(c.limit), "gasPrice": hex(2 * 10**9)})
    for _ in range(1000):
        r = c.rpc("eth_getTransactionReceipt", h)
        if r:
            break
        time.sleep(0.01)
    t = c.rpc("debug_traceTransaction", h, {"tracer": "callTracer"})
    return int(r["status"], 16) == 1, int(r["gasUsed"], 16), sum(int(x["gasUsed"], 16) for x in t.get("calls", []))


def main():
    jobs = [(s, i) for s in SCHEMES for i in range(N)]
    with ProcessPoolExecutor(6) as pool:
        both = list(pool.map(key_of, jobs))
        keys = {s: [k for k, _ in both[j * N : j * N + N]] for j, s in enumerate(SCHEMES)}
        chains = {"osaka": Chain(8671, True), "amsterdam": Chain(8672, False, "amsterdam")}
        try:
            at = {r: Alternatives(c, keys) for r, c in chains.items()}
            A = at["osaka"]
            assert A.bridge == at["amsterdam"].bridge
            sel, c = A.sel, A.c
            digests = {s: [c.call(A.bridge[s], sel["digest(bytes32)"] + r) for r in ROOTS] for s in SCHEMES}
            top = 25
            signed = list(pool.map(sign, [(s, i, digests[s]) for s in SCHEMES for i in range(top)]))
            sigs = {(s, r): [signed[j * top + i][r] for i in range(top)] for j, s in enumerate(SCHEMES) for r in range(len(ROOTS))}

            def data(s, ids, r, fn="submit"):
                return sel[fn + "(bytes32,bytes,bytes)"] + abi(ROOTS[r], ("b", bytes(ids)), ("b", b"".join(sigs[s, r][i] for i in ids)))

            spread, breakdown, split, checks = [], [], [], {}
            for s in SCHEMES:
                for k in POINTS[s]:
                    gas = []
                    for r in range(len(ROOTS)):
                        ok, g = A.run(s, k, data(s, range(k), r))
                        assert ok, (s, k, r)
                        gas.append(g)
                    spread.append({"scheme": s, "k": k, "roots": len(ROOTS), "min": min(gas), "mean": round(statistics.mean(gas)),
                                   "max": max(gas), "max_minus_min": max(gas) - min(gas), "headroom_to_cap": CAP - max(gas)})
                    print(spread[-1], flush=True)
                k = POINTS[s][0]
                d = data(s, range(k), 0)
                snap = c.rpc("evm_snapshot")
                c.rpc("anvil_setStorageAt", A.bridge[s], hex(0), "0x" + word(k).hex())
                ok, total, calls = traced(c, A.bridge[s], d)
                c.rpc("evm_revert", snap)
                assert ok
                std, floor = calldata_cost(d)
                charged = max(21000 + std, floor) if total == floor else 21000 + std
                breakdown.append({"scheme": s, "k": k, "total": total, "base_and_calldata": charged, "floor_binds": total == floor,
                                  "external_calls": calls, "bridge_rest": total - charged - calls})
                print(breakdown[-1], flush=True)

            s, ids = "ML-DSA-87", list(range(21))
            for rules, ch in chains.items():
                B = at[rules]
                snap = ch.rpc("evm_snapshot")
                ch.rpc("anvil_setStorageAt", B.bridge[s], hex(0), "0x" + word(21).hex())
                accepted = lambda: ch.call(B.bridge[s], sel["accepted(bytes32)"] + ROOTS[0])[-1] == 1
                ok1, g1, _ = ch.send(B.bridge[s], data(s, ids[:11], 0, "contribute"), CAP)
                checks[f"{rules}: 11 of 21 contributed, not yet accepted"] = ok1 and not accepted()
                ok2, g2, _ = ch.send(B.bridge[s], data(s, ids[11:], 0, "contribute"), CAP)
                checks[f"{rules}: accepted once the other 10 are contributed"] = ok2 and accepted()
                ok3, _, _ = ch.send(B.bridge[s], data(s, ids[11:], 0, "contribute"), CAP)
                checks[f"{rules}: a further contribution is refused"] = not ok3
                ch.rpc("evm_revert", snap)
                split.append({"scheme": s, "rules": rules, "first_11": g1, "next_10": g2, "total": g1 + g2})
                print(split[-1], flush=True)
        finally:
            for ch in chains.values():
                ch.proc.kill()
    write("variance.csv", spread)
    write("breakdown.csv", breakdown)
    write("contribute.csv", split)
    print(json.dumps(checks, indent=1))
    assert all(checks.values())


if __name__ == "__main__":
    main()
