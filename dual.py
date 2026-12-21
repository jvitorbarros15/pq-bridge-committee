"""Quorums that need a lattice family and a hash-based family together (src/Dual.sol).

hybrid: 31 members, each with a Falcon-512 and an LMS key; 21 of 31 sign with both.
split:  42 members, 21 with Falcon-512 and 21 with LMS; 11 of each must sign.
Both tolerate f = 10 corrupt members even if one family is broken, and f members offline.
"""
import hashlib
import json
from concurrent.futures import ProcessPoolExecutor

from alternatives import FALCON, LMS, bytes_array, falcon_committee, key_of, lms, sign
from measure import CAP, TOOLS, Chain, abi, artifact, code_contract, keccak, write

F, L = "Falcon-512", "LMS W4 h20"
LMS_SIG = 12 + 32 * (lms.LMOTS[LMS[L]][2] + 1) + 640
DESIGNS = {"hybrid": (31, 21, 31, 21), "split": (21, 11, 21, 11)}   # Falcon members, threshold, LMS members, threshold
OFFSET = {"hybrid": 0, "split": 31}   # LMS signers are one-time keys here: never reuse one across bridges
ROOT = hashlib.sha256(b"dual-root").digest()
out = TOOLS / "build/out"
err = lambda e: keccak(e.encode())[:4]


def deploy(c, fkeys, lkeys, tf, tl):
    helper = bytes.fromhex((TOOLS / "src/falcon8/test/f1600_zknox.hex").read_text().strip().replace("0x", ""))
    _, h = c.must(None, b"\x61" + len(helper).to_bytes(2, "big") + bytes.fromhex("80600a5f395ff3") + helper)
    _, v = c.must(None, artifact(TOOLS / "src/falcon8/out", FALCON[F][1] + ".sol", FALCON[F][1])[0] + abi(h))
    listed = [(keccak(k), c.must(None, code_contract(k))[1]) for k in fkeys]
    _, fb = c.must(None, artifact(out, "Falcon.sol", "FalconBridge")[0] + abi(tf, ("b", falcon_committee(listed)), v, 2 * FALCON[F][0]))
    _, lb = c.must(None, artifact(out, "Lms.sol", "LmsBridge")[0] + abi(tl, ("b", bytes_array(lkeys)), LMS_SIG))
    _, gate = c.must(None, artifact(out, "Dual.sol", "DualQuorum")[0] + abi(fb, lb))
    return fb, lb, gate


def main():
    with ProcessPoolExecutor(6) as pool:
        fkeys = [k for k, _ in pool.map(key_of, [(F, i) for i in range(31)])]
        lkeys = [k for k, _ in pool.map(key_of, [(L, i) for i in range(52)])]
        chains = {"osaka": Chain(8664, False), "capped": Chain(8665, True), "amsterdam": Chain(8666, False, "amsterdam")}
        bsel = artifact(out, "Bridge.sol", "EcdsaBridge")[1]
        gsel = artifact(out, "Dual.sol", "DualQuorum")[1]
        rows, checks = [], {}
        try:
            for name, (nf, tf, nl, tl) in DESIGNS.items():
                lk = lkeys[OFFSET[name] : OFFSET[name] + nl]
                made = {r: deploy(c, fkeys[:nf], lk, tf, tl) for r, c in chains.items()}
                assert len({m for m in made.values()}) == 1
                fb, lb, gate = made["osaka"]
                c = chains["osaka"]
                mf, ml = (c.call(b, bsel["digest(bytes32)"] + ROOT) for b in (fb, lb))
                sf = [x[0] for x in pool.map(sign, [(F, i, [mf]) for i in range(tf)])]
                sl = [x[0] for x in pool.map(sign, [(L, OFFSET[name] + i, [ml]) for i in range(tl)])]
                half = lambda ids, sg: (("b", bytes(ids)), ("b", b"".join(sg)))
                both = gsel["submit(bytes32,bytes,bytes,bytes,bytes)"] + abi(ROOT, *half(range(tf), sf), *half(range(tl), sl))
                one_f = bsel["submit(bytes32,bytes,bytes)"] + abi(ROOT, *half(range(tf), sf))
                one_l = bsel["submit(bytes32,bytes,bytes)"] + abi(ROOT, *half(range(tl), sl))
                short = gsel["submit(bytes32,bytes,bytes,bytes,bytes)"] + abi(ROOT, *half(range(tf), sf), *half(range(tl - 1), sl[:-1]))
                row = {"design": name, "members": nf + nl if name == "split" else nf, "falcon_signatures": tf, "lms_signatures": tl}
                for r, ch in chains.items():
                    snap = ch.rpc("evm_snapshot")
                    ok, gas, _ = ch.send(gate, both)
                    row[f"one_tx_{r}"] = gas if ok else "does not fit"
                    if r == "osaka":
                        checks[f"{name}: accepted after one transaction"] = ok and ch.call(gate, gsel["accepted(bytes32)"] + ROOT)[-1] == 1
                    ch.rpc("evm_revert", snap)
                    if r != "capped":
                        snap = ch.rpc("evm_snapshot")
                        g1, _ = ch.must(fb, one_f)
                        checks[f"{name} ({r}): not accepted with the lattice half only"] = ch.call(gate, gsel["accepted(bytes32)"] + ROOT)[-1] == 0
                        g2, _ = ch.must(lb, one_l)
                        checks[f"{name} ({r}): accepted once both halves are in"] = ch.call(gate, gsel["accepted(bytes32)"] + ROOT)[-1] == 1
                        row[f"two_tx_{r}"] = f"{g1}+{g2}"
                        ch.rpc("evm_revert", snap)
                checks[f"{name}: one hash-based signature short is refused"] = c.reverts(gate, short, err("BelowThreshold()"))
                rows.append(row)
                print(row, flush=True)
        finally:
            for ch in chains.values():
                ch.proc.kill()
    write("dual.csv", rows)
    print(json.dumps(checks, indent=1))
    assert all(checks.values())


if __name__ == "__main__":
    main()
