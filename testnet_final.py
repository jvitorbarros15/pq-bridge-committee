"""Fifth Sepolia round: the final contracts, reusing the verifiers and key contracts of earlier rounds.

python testnet_final.py rehearse | send
Earlier rounds ran bridges without the STOP check, a registry without the STOP check at registration
and the gate before joint rotation. Verifiers and key contracts are unchanged and cannot change, so
this round deploys only the final bridges, registry and gate and runs on them:
  quorums of 21 for Falcon-512, Falcon-1024, LMS, ML-DSA-44 and ML-DSA-65;
  62 ML-DSA-65 keys registered and finalized, a wrong claim disputed, a 21-of-31 bridge through the
  registry rotated to 31 other keys, a batch of 256 by the new committee and two messages executed;
  the hybrid gate: a joint rotation to 31 new members, a 21 + 21 batch quorum in one transaction
  by the new committee and a message executed.
"""
import hashlib
import json
import random
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor

from alternatives import FALCON, LMS, MLDSA, bytes_array, falcon_committee, key_of, lms, sign
from bind import corrupt
from dual import LMS_SIG
from measure import CAP, Signer, abi, artifact, code_contract, committee, keccak, pairs, word, write
from testnet import BOND, CHAIN_ID, HOME, PUBLIC, TOOLS, WINDOW, Wallet
from testnet_extra import execute, leaf, proof, tree

DONE_BEFORE = 129 + 68 + 8 + 210
K, N, M = 21, 31, "ML-DSA-65"
F, L = "Falcon-512", "LMS W4 h20"
LMS_BASE = {"quorum": 200, "gate": 300, "gate new": 331}   # LMS test keys never used before
err = lambda e: keccak(e.encode())[:4]


class Later(Wallet):
    def signed(self, nonce, *rest):
        return super().signed(nonce + DONE_BEFORE, *rest)


def created(sender, nonce):
    n = nonce.to_bytes((nonce.bit_length() + 7) // 8, "big")
    n = n if len(n) == 1 and n[0] < 0x80 else bytes([0x80 + len(n)]) + n
    body = b"\x94" + bytes.fromhex(sender[2:]) + n
    return "0x" + keccak(bytes([0xC0 + len(body)]) + body)[12:].hex()


def run(w, first, extra, mldsa):
    out = TOOLS / "build/out"
    code = lambda file, name: artifact(out, file + ".sol", name)[0]
    sel = artifact(out, "Bridge.sol", "EcdsaBridge")[1]
    rsel = artifact(out, "KeyRegistry.sol", "KeyRegistry")[1]
    gsel = artifact(out, "Dual.sol", "DualQuorum")[1]
    gbsel = artifact(out, "GatedFalcon.sol", "GatedFalconBridge")[1]
    at = lambda log, label: log[label]["receipt"]["contractAddress"]
    v = {s: at(first, f"{s} verifier") for s in ("Falcon-512", "Falcon-1024", "ML-DSA-44", M)}
    checks, root = {}, hashlib.sha256(b"final-root").digest()
    with ProcessPoolExecutor(6) as pool:
        # final bridges on the keys of the first round
        pq = ["Falcon-512", "Falcon-1024", "ML-DSA-44", M]
        made = list(pool.map(key_of, [(s, i) for s in pq for i in range(K)]))
        keys = {s: [k for k, _ in made[j * K : j * K + K]] for j, s in enumerate(pq)}
        lkeys = [k for k, _ in pool.map(key_of, [(L, LMS_BASE["quorum"] + i) for i in range(K)])]
        stored = {s: [at(first, f"{s} key {i} part 0") for i in range(K)] for s in pq if s != M}
        mpairs = [(at(first, f"{M} key {i} part 0"), at(first, f"{M} key {i} part 1")) for i in range(K)]
        init = {**{s: code("Falcon", "FalconBridge") + abi(K, ("b", falcon_committee([(keccak(k), a) for k, a in zip(keys[s], stored[s])])), v[s], 2 * FALCON[s][0]) for s in FALCON},
                L: code("Lms", "LmsBridge") + abi(K, ("b", bytes_array(lkeys)), LMS_SIG),
                "ML-DSA-44": code("MlDsa", "MlDsaBridge") + abi(K, ("b", committee(stored["ML-DSA-44"])), v["ML-DSA-44"], len(keys["ML-DSA-44"][0]), Signer.SIZES["ML-DSA-44"][1], 1),
                M: code("Bridge", "ZknoxBridge") + abi(K, ("b", pairs(mpairs)), v[M], 0)}
        order = [*FALCON, L, "ML-DSA-44", M]
        bridge = dict(zip(order, w.deploy(*[(f"final {s} bridge", init[s]) for s in order])))
        m = {s: w.call(bridge[s], sel["digest(bytes32)"] + root) for s in order}
        base = lambda s: LMS_BASE["quorum"] if s == L else 0
        flat = [x[0] for x in pool.map(sign, [(s, base(s) + i, [m[s]]) for s in order for i in range(K)])]
        sigs = {s: flat[j * K : j * K + K] for j, s in enumerate(order)}
        submit = lambda r, ids, sg: sel["submit(bytes32,bytes,bytes)"] + abi(r, ("b", bytes(ids)), ("b", b"".join(sg)))
        w.send([(f"final {s} quorum", bridge[s], submit(root, range(K), sigs[s]), CAP, 0) for s in order])
        for s in order:
            checks[f"{s}: root accepted"] = w.call(bridge[s], sel["accepted(bytes32)"] + root)[-1] == 1

        # registry: 62 keys, one wrong claim disputed
        mk = list(pool.map(key_of, [(M, i) for i in range(2 * N)]))
        pks = [pk for _, pk in mk]
        hashes = [keccak(pk) for pk in pks]
        halves = mpairs + [(at(mldsa, f"{M} key {i} part 0"), at(mldsa, f"{M} key {i} part 1")) for i in range(K, 2 * N)]
        reg, wrong = w.deploy(("final key registry", code("KeyRegistry", "KeyRegistry") + abi(BOND, WINDOW)),
                              ("final wrong key part 0", code_contract(corrupt(mk[0][0], 0)[:19056])))
        claim = lambda i, pair: rsel["register(bytes,address,address)"] + abi(("b", pks[i]), *pair)
        w.send([("final register a wrong key", reg, claim(0, (wrong, halves[0][1])), None, BOND)])
        challenge = lambda pair: rsel["challenge(address,address,bytes,uint256)"] + abi(*pair, ("b", pks[0]), 0)
        w.send([(f"final register key {i}", reg, claim(i, halves[i]), None, BOND) for i in range(2 * N)])
        if "final challenge the wrong key" not in w.done:
            checks["a correct key cannot be challenged"] = w.reverts(reg, challenge(halves[0]), err("PartIsCorrect()"))
        w.send([("final challenge the wrong key", reg, challenge((wrong, halves[0][1])), None, 0)])
        if "final finalize key 0" not in w.done:
            if w.expected:
                print("waiting for the challenge window", flush=True)
                time.sleep(WINDOW + 30)
            else:
                w.rpc("evm_increaseTime", WINDOW + 1)
                w.rpc("evm_mine")
        w.send([(f"final finalize key {i}", reg, rsel["finalize(bytes32,address,address)"] + abi(hashes[i], *halves[i]), None, 0) for i in range(2 * N)])
        checks["all 62 keys are final"] = all(w.call(reg, rsel["keyOf(bytes32)"] + h)[-20:].hex() == halves[i][1][2:].lower() for i, h in enumerate(hashes))

        # ML-DSA-65 through the registry: rotation, batch, execution
        bcode, bsel = artifact(out, "Bridge.sol", "ZknoxBridge")
        (mb,) = w.deploy(("final ML-DSA-65 bridge through the registry, 21 of 31", bcode + abi(K, ("b", committee(hashes[:N])), v[M], reg)))

        def quorum(b, r, first_key, who, scheme=M):
            d = w.call(b, bsel["digest(bytes32)"] + r)
            sg = [x[0] for x in pool.map(sign, [(scheme, first_key + i, [d]) for i in who])]
            return submit(r, who, sg)

        new = committee(hashes[N:])
        who = sorted(random.Random(65).sample(range(N), K))
        rot = w.call(mb, bsel["rotationRoot(bytes,uint256)"] + abi(("b", new), K))
        if "final ML-DSA-65 rotation quorum" not in w.done:
            checks["20 of 31 is refused"] = w.reverts(mb, quorum(mb, rot, 0, who[:-1]), err("BelowThreshold()"))
        w.send([("final ML-DSA-65 rotation quorum", mb, quorum(mb, rot, 0, who), CAP, 0)])
        w.send([("final ML-DSA-65 rotate through the registry", mb, bsel["rotate(bytes,uint256)"] + abi(("b", new), K), None, 0)])
        msgs = [(1, n, CHAIN_ID, int(mb, 16), 0xE0, 0xA0 + n, 1000 + n) for n in range(256)]
        levels = tree([leaf(x) for x in msgs])
        broot = levels[-1][0]
        checks["the old committee is refused after rotation"] = w.reverts(mb, quorum(mb, broot, 0, who), err("BadSignature()"))
        who2 = sorted(random.Random(165).sample(range(N), K))
        w.send([("final ML-DSA-65 batch of 256, new committee", mb, quorum(mb, broot, N, who2), CAP, 0)])
        w.send([(f"final ML-DSA-65 execute message {i}", mb, execute(broot, msgs[i], proof(levels, i)), None, 0) for i in (0, 201)])
        checks["a replayed message is refused"] = w.reverts(mb, execute(broot, msgs[0], proof(levels, 0)), err("Replay()"))

        # hybrid gate: quorum, joint rotation, execution
        fkeys = [k for k, _ in pool.map(key_of, [(F, i) for i in range(N)])]
        fnew = [k for k, _ in pool.map(key_of, [(F, i) for i in range(N, 2 * N)])]
        gl = [k for k, _ in pool.map(key_of, [(L, LMS_BASE["gate"] + i) for i in range(N)])]
        gl_new = [k for k, _ in pool.map(key_of, [(L, LMS_BASE["gate new"] + i) for i in range(N)])]
        fcode = [at(extra, f"{F} key {i}") for i in range(N)]
        fnew_code = [at(extra, f"{F} key {i}") for i in range(N, 2 * N)]
        label = "final gated Falcon-512 bridge"
        nonce = DONE_BEFORE + (w.done[label]["nonce"] if label in w.done else len(w.done))
        pfb, plb, gate = (created(w.me, nonce + j) for j in range(3))
        fc = falcon_committee([(keccak(k), a) for k, a in zip(fkeys, fcode)])
        fb, lb, made = w.deploy((label, code("GatedFalcon", "GatedFalconBridge") + abi(gate, K, ("b", fc), v[F], 2 * FALCON[F][0])),
                                ("final gated LMS bridge", code("GatedLms", "GatedLmsBridge") + abi(gate, K, ("b", bytes_array(gl)), LMS_SIG)),
                                ("final dual quorum gate", code("Dual", "DualQuorum") + abi(pfb, plb)))
        checks["the gate is where both bridges expect it"] = made.lower() == gate and fb.lower() == pfb and lb.lower() == plb
        half = lambda ids, sg: (("b", bytes(ids)), ("b", b"".join(sg)))
        both = gsel["submit(bytes32,bytes,bytes,bytes,bytes)"]

        def halves_for(r, fbase, lbase):
            df, dl = (w.call(b, sel["digest(bytes32)"] + r) for b in (fb, lb))
            sf = [x[0] for x in pool.map(sign, [(F, fbase + i, [df]) for i in range(K)])]
            sl = [x[0] for x in pool.map(sign, [(L, lbase + i, [dl]) for i in range(K)])]
            return sf, sl

        # test LMS keys have one real leaf, so the first committee signs only the rotation
        fcn = falcon_committee([(keccak(k), a) for k, a in zip(fnew, fnew_code)])
        lcn = bytes_array(gl_new)
        tail = abi(("b", fcn), K, ("b", lcn), K)
        rr = w.call(gate, gsel["rotationRoot(bytes,uint256,bytes,uint256)"] + tail)
        rf, rl = halves_for(rr, 0, LMS_BASE["gate"])
        w.send([("final gate rotation, lattice half", fb, sel["submit(bytes32,bytes,bytes)"] + abi(rr, *half(range(K), rf)), CAP, 0)])
        if "final gate rotation, hash-based half" not in w.done:
            checks["gate: one half cannot rotate"] = w.reverts(gate, gsel["rotate(bytes,uint256,bytes,uint256)"] + tail, err("NotApproved()"))
            checks["gate: a lattice quorum alone cannot rotate its bridge"] = w.reverts(fb, gbsel["rotate(bytes,uint256)"] + abi(("b", fcn), K), err("NotApproved()"))
        w.send([("final gate rotation, hash-based half", gate, both + abi(rr, ("b", b""), ("b", b""), *half(range(K), rl)), CAP, 0)])
        # the first attempt ran out of gas on Sepolia (limit 2.11M from the rehearsal, 2.19M needed); kept in the log
        w.send([("final gate joint rotation, resent", gate, gsel["rotate(bytes,uint256,bytes,uint256)"] + tail, 3_000_000, 0)])
        checks["gate: the same rotation cannot run twice"] = w.reverts(gate, gsel["rotate(bytes,uint256,bytes,uint256)"] + tail, err("NotApproved()"))

        gm = [(1, n, CHAIN_ID, int(gate, 16), 0xE0, 0xB0 + n, 2000 + n) for n in range(256)]
        glv = tree([leaf(x) for x in gm])
        groot = glv[-1][0]
        of, _ = halves_for(groot, 0, LMS_BASE["gate new"])
        nf, nl = halves_for(groot, N, LMS_BASE["gate new"])
        checks["gate: the old lattice committee is refused"] = w.reverts(gate, both + abi(groot, *half(range(K), of), *half(range(K), nl)), err("BadSignature()"))
        w.send([("final gate batch of 256, new committee 21 + 21", gate, both + abi(groot, *half(range(K), nf), *half(range(K), nl)), 24_000_000, 0)])
        checks["gate: a half bridge refuses a message addressed to the gate"] = w.reverts(fb, execute(groot, gm[0], proof(glv, 0)), err("WrongDestination()"))
        w.send([("final gate execute message 0", gate, execute(groot, gm[0], proof(glv, 0)), None, 0)])
        checks["gate: a replayed message is refused"] = w.reverts(gate, execute(groot, gm[0], proof(glv, 0)), err("Replay()"))
    print(json.dumps(checks, indent=1))
    assert all(checks.values()), checks


def main(mode):
    logs = [json.loads((HOME / f).read_text()) for f in ("sepolia.json", "sepolia_extra.json", "sepolia_mldsa.json")]
    if mode == "rehearse":
        log = HOME / "rehearsal_final.json"
        log.unlink(missing_ok=True)
        node = subprocess.Popen([str(TOOLS / "foundry/anvil.exe"), "--port", "8674", "--hardfork", "amsterdam", "--fork-url", PUBLIC, "--silent"])
        try:
            time.sleep(8)
            w = Later("http://127.0.0.1:8674", log)
            run(w, *logs)
            print(len(w.done), "transactions,", sum(int(d["receipt"]["gasUsed"], 16) for d in w.done.values()), "gas")
        finally:
            node.kill()
    elif mode == "send":
        expected = {k: int(d["receipt"]["gasUsed"], 16) for k, d in json.loads((HOME / "rehearsal_final.json").read_text()).items()}
        w = Later(PUBLIC, HOME / "sepolia_final.json", expected)
        run(w, *logs)
        write("testnet_final.csv", [{"transaction": k, "hash": d["hash"], "block": int(d["receipt"]["blockNumber"], 16), "contract": d["receipt"]["contractAddress"] or "",
                                     "gas_used": int(d["receipt"]["gasUsed"], 16), "gas_rehearsed": expected.get(k, "")} for k, d in w.done.items()])


if __name__ == "__main__":
    main(sys.argv[1])
