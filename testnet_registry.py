"""Sixth Sepolia round: the registry with commit-reveal disputes.

python testnet_registry.py rehearse | send
Reuses the ML-DSA-65 key contracts of the first round and the wrong key contract of the fifth:
a wrong claim and the true claim for the same key are registered, the wrong one is disputed by
commit and reveal, and the true one is finalized after the window.
"""
import json
import subprocess
import sys
import time

from alternatives import key_of
from measure import abi, artifact, keccak, write
from testnet import BOND, HOME, PUBLIC, TOOLS, WINDOW, Wallet
from testnet_final import err

DONE_BEFORE = 415 + 153
M = "ML-DSA-65"


class Later(Wallet):
    def signed(self, nonce, *rest):
        return super().signed(nonce + DONE_BEFORE, *rest)


def run(w, first, final):
    out = TOOLS / "build/out"
    code, rsel = artifact(out, "KeyRegistry.sol", "KeyRegistry")
    at = lambda log, label: log[label]["receipt"]["contractAddress"]
    true = (at(first, f"{M} key 0 part 0"), at(first, f"{M} key 0 part 1"))
    wrong = (at(final, "final wrong key part 0"), true[1])
    _, pk = key_of((M, 0))
    word = lambda x: bytes(12) + bytes.fromhex(x[2:])
    salt = keccak(b"sixth round salt")
    checks = {}

    (reg,) = w.deploy(("registry with commit-reveal", code + abi(BOND, WINDOW)))
    claim = lambda pair: rsel["register(bytes,address,address)"] + abi(("b", pk), *pair)
    w.send([("register a wrong key", reg, claim(wrong), None, BOND), ("register the true key", reg, claim(true), None, BOND)])

    reveal = rsel["challenge(address,address,bytes,uint256,bytes32)"] + abi(*wrong, ("b", pk), 0, salt)
    if "commit to a dispute" not in w.done:
        checks["a dispute without a commitment is refused"] = w.reverts(reg, reveal, err("NotCommitted()"))
    c = keccak(word(w.me) + word(wrong[0]) + word(wrong[1]) + keccak(pk) + (0).to_bytes(32, "big") + salt)
    w.send([("commit to a dispute", reg, rsel["commit(bytes32)"] + c, None, 0)])
    if "reveal the dispute" not in w.done:
        try:
            w.rpc("eth_call", {"from": "0x" + "11" * 20, "to": reg, "data": "0x" + reveal.hex()}, "latest")
            checks["the reveal sent from another address is refused"] = False
        except RuntimeError as e:
            checks["the reveal sent from another address is refused"] = err("NotCommitted()").hex() in str(e)
    w.send([("reveal the dispute", reg, reveal, None, 0)])
    if "finalize the true key" not in w.done:
        if w.expected:
            print("waiting for the challenge window", flush=True)
            time.sleep(WINDOW + 30)
        else:
            w.rpc("evm_increaseTime", WINDOW + 1)
            w.rpc("evm_mine")
    w.send([("finalize the true key", reg, rsel["finalize(bytes32,address,address)"] + abi(keccak(pk), *true), None, 0)])
    checks["the true key is final"] = w.call(reg, rsel["keyOf(bytes32)"] + keccak(pk))[-20:].hex() == true[1][2:].lower()
    print(json.dumps(checks, indent=1))
    assert all(checks.values()), checks



def main(mode):
    logs = [json.loads((HOME / f).read_text()) for f in ("sepolia.json", "sepolia_final.json")]
    if mode == "rehearse":
        log = HOME / "rehearsal_registry.json"
        log.unlink(missing_ok=True)
        node = subprocess.Popen([str(TOOLS / "foundry/anvil.exe"), "--port", "8675", "--hardfork", "amsterdam", "--fork-url", PUBLIC, "--silent"])
        try:
            time.sleep(8)
            w = Later("http://127.0.0.1:8675", log)
            run(w, *logs)
            print(len(w.done), "transactions,", sum(int(d["receipt"]["gasUsed"], 16) for d in w.done.values()), "gas")
        finally:
            node.kill()
    elif mode == "send":
        expected = {k: int(d["receipt"]["gasUsed"], 16) for k, d in json.loads((HOME / "rehearsal_registry.json").read_text()).items()}
        w = Later(PUBLIC, HOME / "sepolia_registry.json", expected)
        run(w, *logs)
        write("testnet_registry.csv", [{"transaction": k, "hash": d["hash"], "block": int(d["receipt"]["blockNumber"], 16), "contract": d["receipt"]["contractAddress"] or "",
                                        "gas_used": int(d["receipt"]["gasUsed"], 16), "gas_rehearsed": expected.get(k, "")} for k, d in w.done.items()])


if __name__ == "__main__":
    main(sys.argv[1])
