"""Quorums that need a lattice family and a hash-based family together (src/Dual.sol).

hybrid: 31 members, each with a Falcon-512 and an LMS key; 21 of 31 sign with both.
split:  42 members, 21 with Falcon-512 and 21 with LMS; 11 of each must sign.
Every message names the gate as destination and only the gate executes it.
The hybrid design also rotates to 31 new members, which only both quorums together can approve.
"""
import hashlib
import json
from concurrent.futures import ProcessPoolExecutor

from alternatives import FALCON, LMS, bytes_array, falcon_committee, key_of, lms, sign
from testnet_extra import execute, leaf, proof, tree
from measure import SENDER, TOOLS, Chain, abi, artifact, code_contract, keccak, write

F, L = "Falcon-512", "LMS W4 h20"
LMS_SIG = 12 + 32 * (lms.LMOTS[LMS[L]][2] + 1) + 640
DESIGNS = {"hybrid": (31, 21, 31, 21), "split": (21, 11, 21, 11)}   # Falcon members, threshold, LMS members, threshold
OFFSET = {"hybrid": 0, "split": 31}   # LMS signers are one-time keys here: never reuse one across bridges
ROOT = hashlib.sha256(b"dual-root").digest()
out = TOOLS / "build/out"
err = lambda e: keccak(e.encode())[:4]


def created(sender, nonce):
    """The address CREATE gives a sender's transaction with this nonce."""
    n = nonce.to_bytes((nonce.bit_length() + 7) // 8, "big")
    n = n if len(n) == 1 and n[0] < 0x80 else bytes([0x80 + len(n)]) + n
    body = b"\x94" + bytes.fromhex(SENDER[2:]) + n
    return "0x" + keccak(bytes([0xC0 + len(body)]) + body)[12:].hex()


def falcon_listed(c, keys):
    return [(keccak(k), c.must(None, code_contract(k))[1]) for k in keys]


def deploy(c, fkeys, lkeys, tf, tl, lms_bridge=("StrictLms.sol", "StrictLmsBridge")):
    helper = bytes.fromhex((TOOLS / "src/falcon8/test/f1600_zknox.hex").read_text().strip().replace("0x", ""))
    _, h = c.must(None, b"\x61" + len(helper).to_bytes(2, "big") + bytes.fromhex("80600a5f395ff3") + helper)
    _, v = c.must(None, artifact(TOOLS / "src/falcon8/out", FALCON[F][1] + ".sol", FALCON[F][1])[0] + abi(h))
    listed = falcon_listed(c, fkeys)
    # the bridges name the gate and the gate names the bridges, so the gate's address is computed first
    gate = created(SENDER, int(c.rpc("eth_getTransactionCount", SENDER, "latest"), 16) + 2)
    _, fb = c.must(None, artifact(out, "GatedFalcon.sol", "GatedFalconBridge")[0] + abi(gate, tf, ("b", falcon_committee(listed)), v, 2 * FALCON[F][0]))
    _, lb = c.must(None, artifact(out, *lms_bridge)[0] + abi(gate, tl, ("b", bytes_array(lkeys)), LMS_SIG))
    _, made = c.must(None, artifact(out, "Dual.sol", "DualQuorum")[0] + abi(fb, lb))
    assert made.lower() == gate
    return fb, lb, made


def rotation(c, pool, fb, lb, gate, fkeys, lkeys, checks, rules):
    """Rotate the hybrid gate to 31 new members, then accept a root signed by the new committee."""
    snap = c.rpc("evm_snapshot")
    bsel = artifact(out, "GatedFalcon.sol", "GatedFalconBridge")[1]
    gsel = artifact(out, "Dual.sol", "DualQuorum")[1]
    fc, lc = falcon_committee(falcon_listed(c, fkeys)), bytes_array(lkeys)
    tail = abi(("b", fc), 21, ("b", lc), 21)
    d = c.call(gate, gsel["rotationRoot(bytes,uint256,bytes,uint256)"] + tail)
    own = c.call(fb, bsel["rotationRoot(bytes,uint256)"] + abi(("b", fc), 21))
    mf = [c.call(fb, bsel["digest(bytes32)"] + x) for x in (d, own)]
    ml = c.call(lb, bsel["digest(bytes32)"] + d)
    sf = list(pool.map(sign, [(F, i, mf) for i in range(21)]))
    half = lambda sg: (("b", bytes(range(21))), ("b", b"".join(sg)))
    submit = bsel["submit(bytes32,bytes,bytes)"]
    rotate = gsel["rotate(bytes,uint256,bytes,uint256)"] + tail
    lown = c.call(lb, bsel["rotationRoot(bytes,uint256)"] + abi(("b", lc), 21))
    sl2 = list(pool.map(sign, [(L, i, [ml, c.call(lb, bsel["digest(bytes32)"] + lown)]) for i in range(21)]))
    sl = [x[0] for x in sl2]
    inner = c.rpc("evm_snapshot")
    checks[f"rotation ({rules}): the hash-based bridge takes no quorum from outside the gate"] = c.reverts(lb, submit + abi(lown, *half([x[1] for x in sl2])), err("NotApproved()"))
    checks[f"rotation ({rules}): a hash-based quorum alone cannot rotate its bridge"] = c.reverts(lb, bsel["rotate(bytes,uint256)"] + abi(("b", lc), 21), err("NotApproved()"))
    checks[f"rotation ({rules}): nobody but the gate calls rotateByGate on the hash-based bridge"] = c.reverts(lb, bsel["rotateByGate(bytes,uint256)"] + abi(("b", lc), 21), err("NotApproved()"))
    c.rpc("evm_revert", inner)
    early = gsel["submit(bytes32,bytes,bytes,bytes,bytes)"] + abi(d, ("b", b""), ("b", b""), *half(sl))
    checks[f"rotation ({rules}): the hash-based half is refused before the lattice half"] = c.reverts(gate, early, err("BelowThreshold()"))
    c.must(fb, submit + abi(own, *half([x[1] for x in sf])))
    checks[f"rotation ({rules}): a lattice quorum alone cannot rotate its bridge"] = c.reverts(fb, bsel["rotate(bytes,uint256)"] + abi(("b", fc), 21), err("NotApproved()"))
    checks[f"rotation ({rules}): nobody but the gate calls rotateByGate"] = c.reverts(fb, bsel["rotateByGate(bytes,uint256)"] + abi(("b", fc), 21), err("NotApproved()"))
    approve_f = c.must(fb, submit + abi(d, *half([x[0] for x in sf])))[0]
    checks[f"rotation ({rules}): the lattice half of the gate's rotation root is not enough"] = c.reverts(gate, rotate, err("NotApproved()"))
    approve_l = c.must(gate, gsel["submit(bytes32,bytes,bytes,bytes,bytes)"] + abi(d, ("b", b""), ("b", b""), *half(sl)))[0]
    install = c.must(gate, rotate)[0]
    checks[f"rotation ({rules}): the same rotation cannot run twice"] = c.reverts(gate, rotate, err("NotApproved()"))
    root = hashlib.sha256(b"dual-root-after-rotation").digest()
    nf, nl = (c.call(b, bsel["digest(bytes32)"] + root) for b in (fb, lb))
    newf = [x[0] for x in pool.map(sign, [(F, 31 + i, [nf]) for i in range(21)])]
    newl = [x[0] for x in pool.map(sign, [(L, 52 + i, [nl]) for i in range(21)])]
    oldf = [x[0] for x in pool.map(sign, [(F, i, [nf]) for i in range(21)])]
    both = gsel["submit(bytes32,bytes,bytes,bytes,bytes)"]
    ok, _, _ = c.send(gate, both + abi(root, *half(oldf), *half(newl)))
    checks[f"rotation ({rules}): the old lattice committee is refused"] = not ok
    ok, after, _ = c.send(gate, both + abi(root, *half(newf), *half(newl)))
    checks[f"rotation ({rules}): the new committee is accepted"] = ok and c.call(gate, gsel["accepted(bytes32)"] + root)[-1] == 1
    c.rpc("evm_revert", snap)
    return {"rotation_lattice_half": approve_f, "rotation_hash_half": approve_l, "rotation_install": install, "quorum_after_rotation": after}


def main():
    with ProcessPoolExecutor(6) as pool:
        fkeys = [k for k, _ in pool.map(key_of, [(F, i) for i in range(31)])]
        lkeys = [k for k, _ in pool.map(key_of, [(L, i) for i in range(83)])]
        fnew = [k for k, _ in pool.map(key_of, [(F, i) for i in range(31, 62)])]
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
                one_l = gsel["submit(bytes32,bytes,bytes,bytes,bytes)"] + abi(ROOT, ("b", b""), ("b", b""), *half(range(tl), sl))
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
                        g2, _ = ch.must(gate, one_l)
                        checks[f"{name} ({r}): accepted once both halves are in"] = ch.call(gate, gsel["accepted(bytes32)"] + ROOT)[-1] == 1
                        row[f"two_tx_{r}"] = f"{g1}+{g2}"
                        ch.rpc("evm_revert", snap)
                gcode = artifact(out, "Dual.sol", "DualQuorum")[0]
                checks[f"{name}: a gate over the same bridge twice is refused"] = c.reverts(None, gcode + abi(fb, fb), err("BadGate()"))
                checks[f"{name}: a second gate over bridges that name another gate is refused"] = c.reverts(None, gcode + abi(fb, lb), err("BadGate()"))
                checks[f"{name}: one hash-based signature short is refused"] = c.reverts(gate, short, err("BelowThreshold()"))
                shortf = gsel["submit(bytes32,bytes,bytes,bytes,bytes)"] + abi(ROOT, *half(range(tf - 1), sf[:-1]), *half(range(tl), sl))
                checks[f"{name}: one lattice signature short is refused"] = c.reverts(gate, shortf, err("BelowThreshold()"))
                tok, to, cid = "0x" + "11" * 20, "0x" + "22" * 20, int(c.rpc("eth_chainId"), 16)
                msgs = [(1, 0, cid, gate, tok, to, 5), (1, 1, cid, fb, tok, to, 7)]
                levels = tree([leaf(m) for m in msgs])
                er = levels[-1][0]
                ef, el = (c.call(b, bsel["digest(bytes32)"] + er) for b in (fb, lb))
                esf = [x[0] for x in pool.map(sign, [(F, i, [ef]) for i in range(tf)])]
                esl = [x[0] for x in pool.map(sign, [(L, OFFSET[name] + i, [el]) for i in range(tl)])]
                run = execute(er, msgs[0], proof(levels, 0))
                for r, ch in chains.items():
                    if r == "capped":
                        continue
                    snap = ch.rpc("evm_snapshot")
                    ch.must(fb, bsel["submit(bytes32,bytes,bytes)"] + abi(er, *half(range(tf), esf)))
                    checks[f"{name} ({r}): a root of the lattice half alone executes nothing"] = ch.reverts(gate, run, err("BadProof()"))
                    ch.must(gate, gsel["submit(bytes32,bytes,bytes,bytes,bytes)"] + abi(er, ("b", b""), ("b", b""), *half(range(tl), esl)))
                    checks[f"{name} ({r}): a half bridge refuses a message addressed to the gate"] = ch.reverts(fb, run, err("WrongDestination()"))
                    ok, gas, _ = ch.send(gate, run)
                    checks[f"{name} ({r}): the gate executes a message of a root both quorums accepted"] = ok
                    row[f"execute_{r}"] = gas
                    checks[f"{name} ({r}): the gate refuses a replayed message"] = ch.reverts(gate, run, err("Replay()"))
                    checks[f"{name} ({r}): the gate refuses a message addressed to a half bridge"] = ch.reverts(gate, execute(er, msgs[1], proof(levels, 1)), err("WrongDestination()"))
                    ch.rpc("evm_revert", snap)
                for r, ch in chains.items():
                    if r == "capped":
                        continue
                    snap = ch.rpc("evm_snapshot")
                    ch.must(fb, one_f)
                    ok, gas, _ = ch.send(gate, both)
                    checks[f"{name} ({r}): a lattice half sent alone first does not block the gate"] = ok and ch.call(gate, gsel["accepted(bytes32)"] + ROOT)[-1] == 1
                    row[f"after_copied_half_{r}"] = gas
                    ch.rpc("evm_revert", snap)
                if name == "hybrid":
                    for r, ch in chains.items():
                        if r != "capped":
                            row.update({f"{k}_{r}": v for k, v in rotation(ch, pool, fb, lb, gate, fnew, lkeys[52:83], checks, r).items()})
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
