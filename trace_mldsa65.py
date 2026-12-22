"""Gas breakdown of one 21-signature ML-DSA-65 quorum, as variance.py does for the other schemes.

Usage: python trace_mldsa65.py   (appends a row to breakdown.csv)
Same ZKNOX verifier, keys and bridge as measure.py, on Osaka with the transaction cap.
"""
import csv
import hashlib
import tempfile
from concurrent.futures import ThreadPoolExecutor

from measure import N, OUT, TOOLS, Chain, abi, artifact, calldata_cost, code_contract, pairs, word
from mldsa65 import Signer, expand
from variance import traced


def main():
    pool = ThreadPoolExecutor(6)
    with tempfile.TemporaryDirectory() as tmp:
        signers = list(pool.map(lambda i: Signer(hashlib.sha256(b"qlink-bench-%d" % i).digest(), tmp), range(N)))
        c = Chain(8691, True)
        try:
            helper = bytes.fromhex((TOOLS / "src/zknox/test/f1600_65_init.hex").read_text().strip().replace("0x", ""))
            _, h = c.must(None, helper)
            code, _ = artifact(TOOLS / "src/zknox/out", "ZKNOX_dilithium65.sol", "ZKNOX_dilithium65")
            _, v = c.must(None, code + abi(h))
            keys = []
            for s in signers:
                blob = expand(s.pk)
                keys.append((c.must(None, code_contract(blob[:19056]))[1], c.must(None, code_contract(blob[19056:]))[1]))
            code, sel = artifact(TOOLS / "build/out", "Bridge.sol", "ZknoxBridge")
            _, bridge = c.must(None, code + abi(1, ("b", pairs(keys)), v, 0))
            root = hashlib.sha256(b"root-0").digest()
            m = c.call(bridge, sel["digest(bytes32)"] + root)
            sigs = list(pool.map(lambda s: s.sign(m), signers[:21]))
            data = sel["submit(bytes32,bytes,bytes)"] + abi(root, ("b", bytes(range(21))), ("b", b"".join(sigs)))
            c.rpc("anvil_setStorageAt", bridge, hex(0), "0x" + word(21).hex())
            ok, total, calls = traced(c, bridge, data)
            assert ok
        finally:
            c.proc.kill()
    std, floor = calldata_cost(data)
    charged = floor if total == floor else 21000 + std
    row = {"scheme": "ML-DSA-65", "k": 21, "total": total, "base_and_calldata": charged, "floor_binds": total == floor,
           "external_calls": calls, "bridge_rest": total - charged - calls}
    print(row)
    with open(OUT / "breakdown.csv", newline="", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r["scheme"] != "ML-DSA-65"]
    with open(OUT / "breakdown.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, row.keys())
        w.writeheader()
        w.writerows(rows + [row])


if __name__ == "__main__":
    main()
