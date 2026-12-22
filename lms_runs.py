"""LMS quorum gas at the optimizer settings SKALE's library compiles with.

Usage: python lms_runs.py
The library fails with "stack too deep" at 5,000 runs and above; 1,000 is the highest setting tried
that compiles. Builds: build/out (200 runs, the setting of every other table) and build/out_lms_1000.
"""
import hashlib
from concurrent.futures import ProcessPoolExecutor

from alternatives import key_of, sign
from dual import LMS_SIG
from alternatives import bytes_array
from measure import TOOLS, Chain, abi, artifact, write

L, K = "LMS W4 h20", 21
ROOTS = [hashlib.sha256(b"lms-runs-%d" % i).digest() for i in range(10)]
BUILDS = {200: TOOLS / "build/out", 1000: TOOLS / "build/out_lms_1000"}


def main():
    with ProcessPoolExecutor(6) as pool:
        keys = [k for k, _ in pool.map(key_of, [(L, i) for i in range(K)])]
        chain, rows = Chain(8691, True), []
        try:
            for runs, out in BUILDS.items():
                code, sel = artifact(out, "Lms.sol", "LmsBridge")
                _, bridge = chain.must(None, code + abi(K, ("b", bytes_array(keys)), LMS_SIG))
                digests = [chain.call(bridge, sel["digest(bytes32)"] + r) for r in ROOTS]
                sigs = list(pool.map(sign, [(L, i, digests) for i in range(K)]))
                for j, r in enumerate(ROOTS):
                    snap = chain.rpc("evm_snapshot")
                    ok, gas, _ = chain.send(bridge, sel["submit(bytes32,bytes,bytes)"] + abi(r, ("b", bytes(range(K))), ("b", b"".join(s[j] for s in sigs))))
                    chain.rpc("evm_revert", snap)
                    assert ok
                    rows.append({"optimizer_runs": runs, "root": j, "gas": gas})
                g = [x["gas"] for x in rows if x["optimizer_runs"] == runs]
                print(runs, min(g), sum(g) // len(g), max(g), flush=True)
        finally:
            chain.proc.kill()
    write("lms_runs.csv", rows)


if __name__ == "__main__":
    main()
