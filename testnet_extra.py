"""Second Sepolia round: a 21-of-31 Falcon-512 committee, its rotation to 31 new keys, and a batch of 256 messages.

python testnet_extra.py rehearse   run on a local fork of Sepolia; nothing is published
python testnet_extra.py send       publish the same transactions; can be stopped and started again
Reuses the Falcon-512 verifier and Keccak helper deployed by testnet.py.
"""
import json
import random
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor

from alternatives import FALCON, falcon_committee, key_of, sign
from measure import CAP, abi, artifact, code_contract, keccak, word, write
from testnet import CHAIN_ID, HOME, PUBLIC, TOOLS, Wallet

S, N, T, BATCH = "Falcon-512", 31, 21, 256
FIRST_ROUND = 129   # transactions sent by testnet.py from the same wallet
EXECUTE = keccak(b"execute(bytes32,(uint256,uint256,uint256,address,address,address,uint256),bytes32[])")[:4]


class Offset(Wallet):
    """Nonces continue after the first round."""
    def signed(self, nonce, *rest):
        return super().signed(nonce + FIRST_ROUND, *rest)


def leaf(msg):
    return keccak(keccak(b"".join(word(x) for x in msg)))


def tree(leaves):
    levels = [leaves]
    while len(levels[-1]) > 1:
        lv = levels[-1]
        levels.append([keccak(min(a, b) + max(a, b)) for a, b in zip(lv[::2], lv[1::2])])
    return levels


def proof(levels, i):
    out = []
    for lv in levels[:-1]:
        out.append(lv[i ^ 1])
        i //= 2
    return out


def execute(root, msg, path):
    return EXECUTE + root + b"".join(word(x) for x in msg) + word(9 * 32) + word(len(path)) + b"".join(path)


def run(w, first):
    own = TOOLS / "build/out"
    sel = artifact(own, "Bridge.sol", "EcdsaBridge")[1]
    bridge_code = artifact(own, "Falcon.sol", "FalconBridge")[0]
    verifier = first[f"{S} verifier"]["receipt"]["contractAddress"]
    err = lambda e: keccak(e.encode())[:4]
    checks = {}
    with ProcessPoolExecutor(6) as pool:
        made = list(pool.map(key_of, [(S, i) for i in range(2 * N)]))
        keys = [k for k, _ in made]
        a = w.deploy(*[(f"{S} key {i}", code_contract(k)) for i, k in enumerate(keys)])
        old = falcon_committee([(keccak(k), x) for k, x in zip(keys[:N], a[:N])])
        new = falcon_committee([(keccak(k), x) for k, x in zip(keys[N:], a[N:])])
        (bridge,) = w.deploy((f"{S} bridge, {T} of {N}", bridge_code + abi(T, ("b", old), verifier, 2 * FALCON[S][0])))

        def quorum(root, base, who):
            m = w.call(bridge, sel["digest(bytes32)"] + root)
            sigs = [x[0] for x in pool.map(sign, [(S, base + i, [m]) for i in who])]
            return sel["submit(bytes32,bytes,bytes)"] + abi(root, ("b", bytes(who)), ("b", b"".join(sigs)))

        who = sorted(random.Random(31).sample(range(N), T))
        rot = w.call(bridge, sel["rotationRoot(bytes,uint256)"] + abi(("b", new), T))
        if "rotation quorum, 21 of 31" not in w.done:
            short = quorum(rot, 0, who[:-1])
            checks["20 of 31 is refused"] = w.reverts(bridge, short, err("BelowThreshold()"))
        w.send([("rotation quorum, 21 of 31", bridge, quorum(rot, 0, who), CAP, 0)])
        w.send([("rotate to 31 new keys", bridge, sel["rotate(bytes,uint256)"] + abi(("b", new), T), CAP, 0)])
        checks["epoch is 1"] = int.from_bytes(w.call(bridge, sel["epoch()"]), "big") == 1

        msgs = [(1, n, CHAIN_ID, int(bridge, 16), 0xE0, 0xA0 + n, 1000 + n) for n in range(BATCH)]
        levels = tree([leaf(x) for x in msgs])
        root = levels[-1][0]
        who2 = sorted(random.Random(62).sample(range(N), T))
        checks["the old committee is refused after rotation"] = w.reverts(bridge, quorum(root, 0, who), err("BadSignature()"))
        w.send([(f"batch of {BATCH}, new committee 21 of 31", bridge, quorum(root, N, who2), CAP, 0)])
        picks = [0, 137]
        w.send([(f"execute message {i}", bridge, execute(root, msgs[i], proof(levels, i)), None, 0) for i in picks])
        for i in picks:
            got = w.call(bridge, sel["credited(address,address)"] + word(0xE0) + word(0xA0 + i))
            checks[f"message {i} credited once"] = int.from_bytes(got, "big") == 1000 + i
        checks["a replayed message is refused"] = w.reverts(bridge, execute(root, msgs[0], proof(levels, 0)), err("Replay()"))
        bent = msgs[1][:6] + (10**9,)
        checks["a changed amount is refused"] = w.reverts(bridge, execute(root, bent, proof(levels, 1)), err("BadProof()"))
    print(json.dumps(checks, indent=1))
    assert all(checks.values()), checks
    return checks


def main(mode):
    first = json.loads((HOME / "sepolia.json").read_text())
    if mode == "rehearse":
        log = HOME / "rehearsal_extra.json"
        log.unlink(missing_ok=True)
        port = 8672
        node = subprocess.Popen([str(TOOLS / "foundry/anvil.exe"), "--port", str(port), "--hardfork", "amsterdam", "--fork-url", PUBLIC, "--silent"])
        try:
            time.sleep(8)
            w = Offset(f"http://127.0.0.1:{port}", log)
            run(w, first)
            total = sum(int(d["receipt"]["gasUsed"], 16) for d in w.done.values())
            print(len(w.done), "transactions,", total, "gas")
        finally:
            node.kill()
    elif mode == "send":
        expected = {k: int(d["receipt"]["gasUsed"], 16) for k, d in json.loads((HOME / "rehearsal_extra.json").read_text()).items()}
        w = Offset(PUBLIC, HOME / "sepolia_extra.json", expected)
        run(w, first)
        write("testnet_extra.csv", [{"transaction": k, "hash": d["hash"], "block": int(d["receipt"]["blockNumber"], 16), "contract": d["receipt"]["contractAddress"] or "",
                                     "gas_used": int(d["receipt"]["gasUsed"], 16), "gas_rehearsed": expected[k]} for k, d in w.done.items()])


if __name__ == "__main__":
    main(sys.argv[1])
