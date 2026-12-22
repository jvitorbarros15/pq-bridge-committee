"""LMS quorum with a per-key leaf counter (src/LmsCounter.sol) against the digest per leaf (src/Lms.sol).

Usage: python lms_counter.py
The counter's steady state is measured after setting each signer's counter to 1, as if an earlier
leaf had been used; test keys have one real leaf, so a second real quorum is not possible.
"""
import hashlib
import json
from concurrent.futures import ProcessPoolExecutor

from alternatives import LMS, bytes_array, key_of, lms, sign
from measure import TOOLS, Chain, abi, artifact, keccak, word, write

L = "LMS W4 h20"
SIG = 12 + 32 * (lms.LMOTS[LMS[L]][2] + 1) + 640
ROOTS = [hashlib.sha256(b"counter-%d" % i).digest() for i in range(2)]
NEXT_LEAF_SLOT = 8
out = TOOLS / "build/out"
err = lambda e: keccak(e.encode())[:4]


def main():
    with ProcessPoolExecutor(6) as pool:
        keys = [k for k, _ in pool.map(key_of, [(L, i) for i in range(31)])]
        chains = {"osaka": Chain(8681, False), "amsterdam": Chain(8682, False, "amsterdam")}
        rows, checks = [], {}
        try:
            made = {}
            for r, c in chains.items():
                _, digest = c.must(None, artifact(out, "Lms.sol", "LmsBridge")[0] + abi(21, ("b", bytes_array(keys)), SIG))
                _, counter = c.must(None, artifact(out, "LmsCounter.sol", "LmsCounterBridge")[0] + abi(21, ("b", bytes_array(keys)), SIG))
                made[r] = (digest, counter)
            assert made["osaka"] == made["amsterdam"]
            digest, counter = made["osaka"]
            sel = artifact(out, "LmsCounter.sol", "LmsCounterBridge")[1]
            c = chains["osaka"]
            m = {b: [c.call(b, sel["digest(bytes32)"] + x) for x in ROOTS] for b in made["osaka"]}
            s = {b: list(pool.map(sign, [(L, i, m[b]) for i in range(21)])) for b in made["osaka"]}
            q = [int.from_bytes(x[0][:4], "big") for x in s[counter]]
            assert min(q) >= 1
            submit = lambda b, r: sel["submit(bytes32,bytes,bytes)"] + abi(ROOTS[r], ("b", bytes(range(21))), ("b", b"".join(x[r] for x in s[b])))
            for r, ch in chains.items():
                row = {"rules": r}
                snap = ch.rpc("evm_snapshot")
                row["digest_per_leaf"] = ch.must(digest, submit(digest, 0))[0]
                checks[f"{r}: digest bridge refuses a second digest at a leaf"] = ch.reverts(digest, submit(digest, 1), err("LeafReused()"))
                row["counter_first_use"] = ch.must(counter, submit(counter, 0))[0]
                checks[f"{r}: counter bridge refuses a second digest at a leaf"] = ch.reverts(counter, submit(counter, 1), err("LeafReused()"))
                ch.rpc("evm_revert", snap)
                snap = ch.rpc("evm_snapshot")
                one = sel["contribute(bytes32,bytes,bytes)"] + abi(ROOTS[0], ("b", bytes([3])), ("b", s[counter][3][0]))
                ch.must(counter, one)
                ok, _, _ = ch.send(counter, submit(counter, 0))
                checks[f"{r}: a signature copied into contribute first does not block the full quorum"] = ok
                ch.rpc("evm_revert", snap)
                snap = ch.rpc("evm_snapshot")
                for k in keys[:21]:
                    slot = keccak(keccak(k) + word(NEXT_LEAF_SLOT))
                    ch.rpc("anvil_setStorageAt", counter, "0x" + slot.hex(), "0x" + word(1).hex())
                assert ch.call(counter, sel["nextLeaf(bytes32)"] + keccak(keys[0]))[-1] == 1
                row["counter_later_use"] = ch.must(counter, submit(counter, 0))[0]
                checks[f"{r}: counter advanced past the leaf"] = ch.call(counter, sel["nextLeaf(bytes32)"] + keccak(keys[0])) == word(q[0] + 1)
                ch.rpc("evm_revert", snap)
                row["saved_later_use"] = row["digest_per_leaf"] - row["counter_later_use"]
                rows.append(row)
                print(row, flush=True)
        finally:
            for ch in chains.values():
                ch.proc.kill()
    write("lms_counter.csv", rows)
    print(json.dumps(checks, indent=1))
    assert all(checks.values())


if __name__ == "__main__":
    main()
