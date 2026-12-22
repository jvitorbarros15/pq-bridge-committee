"""Fourth Sepolia round: the full ML-DSA-65 cycle through the key registry.

python testnet_mldsa.py rehearse | send
Members approve standard FIPS 204 keys by hash; the registry of testnet.py supplies the expansions.
62 keys are registered (key 0 was finalized in the first round) and finalized after one window.
A 21-of-31 committee approves a rotation to 31 other keys, the bridge installs them through the
registry, the new committee approves a batch of 256 messages, and two are executed.
"""
import json
import random
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor

from alternatives import key_of, sign
from measure import CAP, abi, artifact, code_contract, committee, keccak, word, write
from testnet import BOND, CHAIN_ID, HOME, PUBLIC, TOOLS, WINDOW, Wallet
from testnet_extra import execute, leaf, proof, tree

S, N, T, BATCH = "ML-DSA-65", 31, 21, 256
HALF = 19056
DONE_BEFORE = 129 + 68 + 8
err = lambda e: keccak(e.encode())[:4]


class Later(Wallet):
    def signed(self, nonce, *rest):
        return super().signed(nonce + DONE_BEFORE, *rest)


def run(w, first):
    out = TOOLS / "build/out"
    bcode, bsel = artifact(out, "Bridge.sol", "ZknoxBridge")
    rsel = artifact(out, "KeyRegistry.sol", "KeyRegistry")[1]
    at = lambda label: first[label]["receipt"]["contractAddress"]
    verifier, reg = at(f"{S} verifier"), at("Key registry")
    checks = {}
    with ProcessPoolExecutor(6) as pool:
        made = list(pool.map(key_of, [(S, i) for i in range(2 * N)]))
        pks = [pk for _, pk in made]
        hashes = [keccak(pk) for pk in pks]
        old = [(at(f"{S} key {i} part 0"), at(f"{S} key {i} part 1")) for i in range(21)]
        fresh = w.deploy(*[(f"{S} key {i} part {j}", code_contract(made[i][0][j * HALF : j * HALF + HALF])) for i in range(21, 2 * N) for j in range(2)])
        code = old + list(zip(fresh[::2], fresh[1::2]))

        todo = [i for i in range(2 * N) if w.call(reg, rsel["keyOf(bytes32)"] + hashes[i])[-20:] == bytes(20)]
        w.send([(f"register key {i}", reg, rsel["register(bytes,address,address)"] + abi(("b", pks[i]), *code[i]), None, BOND) for i in todo])
        if todo:
            if w.expected:
                print("waiting for the challenge window", flush=True)
                time.sleep(WINDOW + 30)
            else:
                w.rpc("evm_increaseTime", WINDOW + 1)
                w.rpc("evm_mine")
        w.send([(f"finalize key {i}", reg, rsel["finalize(bytes32,address,address)"] + abi(hashes[i], *code[i]), None, 0) for i in todo])
        checks["all 62 keys are final"] = all(w.call(reg, rsel["keyOf(bytes32)"] + h)[-20:].hex() == code[i][1][2:].lower() for i, h in enumerate(hashes))

        (bridge,) = w.deploy((f"{S} bridge through the registry, {T} of {N}", bcode + abi(T, ("b", committee(hashes[:N])), verifier, reg)))

        def quorum(root, base, who):
            m = w.call(bridge, bsel["digest(bytes32)"] + root)
            sigs = [x[0] for x in pool.map(sign, [(S, base + i, [m]) for i in who])]
            return bsel["submit(bytes32,bytes,bytes)"] + abi(root, ("b", bytes(who)), ("b", b"".join(sigs)))

        new = committee(hashes[N:])
        who = sorted(random.Random(65).sample(range(N), T))
        rot = w.call(bridge, bsel["rotationRoot(bytes,uint256)"] + abi(("b", new), T))
        if "rotation quorum, 21 of 31" not in w.done:
            checks["20 of 31 is refused"] = w.reverts(bridge, quorum(rot, 0, who[:-1]), err("BelowThreshold()"))
        w.send([("rotation quorum, 21 of 31", bridge, quorum(rot, 0, who), CAP, 0)])
        w.send([("rotate to 31 new keys through the registry", bridge, bsel["rotate(bytes,uint256)"] + abi(("b", new), T), None, 0)])
        checks["epoch is 1"] = int.from_bytes(w.call(bridge, bsel["epoch()"]), "big") == 1

        msgs = [(1, n, CHAIN_ID, int(bridge, 16), 0xE0, 0xA0 + n, 1000 + n) for n in range(BATCH)]
        levels = tree([leaf(x) for x in msgs])
        root = levels[-1][0]
        checks["the old committee is refused after rotation"] = w.reverts(bridge, quorum(root, 0, who), err("BadSignature()"))
        who2 = sorted(random.Random(165).sample(range(N), T))
        w.send([(f"batch of {BATCH}, new committee 21 of 31", bridge, quorum(root, N, who2), CAP, 0)])
        picks = [0, 201]
        w.send([(f"execute message {i}", bridge, execute(root, msgs[i], proof(levels, i)), None, 0) for i in picks])
        for i in picks:
            got = w.call(bridge, bsel["credited(address,address)"] + word(0xE0) + word(0xA0 + i))
            checks[f"message {i} credited once"] = int.from_bytes(got, "big") == 1000 + i
        checks["a replayed message is refused"] = w.reverts(bridge, execute(root, msgs[0], proof(levels, 0)), err("Replay()"))
        checks["a changed amount is refused"] = w.reverts(bridge, execute(root, msgs[1][:6] + (10**9,), proof(levels, 1)), err("BadProof()"))
    print(json.dumps(checks, indent=1))
    assert all(checks.values()), checks


def main(mode):
    first = json.loads((HOME / "sepolia.json").read_text())
    if mode == "rehearse":
        log = HOME / "rehearsal_mldsa.json"
        log.unlink(missing_ok=True)
        node = subprocess.Popen([str(TOOLS / "foundry/anvil.exe"), "--port", "8674", "--hardfork", "amsterdam", "--fork-url", PUBLIC, "--silent"])
        try:
            time.sleep(8)
            w = Later("http://127.0.0.1:8674", log)
            w.rpc("anvil_setBalance", w.me, hex(10**18))
            run(w, first)
            print(len(w.done), "transactions,", sum(int(d["receipt"]["gasUsed"], 16) for d in w.done.values()), "gas")
        finally:
            node.kill()
    elif mode == "send":
        expected = {k: int(d["receipt"]["gasUsed"], 16) for k, d in json.loads((HOME / "rehearsal_mldsa.json").read_text()).items()}
        w = Later(PUBLIC, HOME / "sepolia_mldsa.json", expected)
        run(w, first)
        write("testnet_mldsa.csv", [{"transaction": k, "hash": d["hash"], "block": int(d["receipt"]["blockNumber"], 16), "contract": d["receipt"]["contractAddress"] or "",
                                     "gas_used": int(d["receipt"]["gasUsed"], 16), "gas_rehearsed": expected.get(k, "")} for k, d in w.done.items()])


if __name__ == "__main__":
    main(sys.argv[1])
