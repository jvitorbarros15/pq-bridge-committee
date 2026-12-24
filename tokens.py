"""Executes a 256-message batch that releases real tokens, with the code of the deployed contracts.

Same batch shape as batch_full.py (128 new recipients, then the same 128 again) through TokenBridge.sol,
under current and upcoming rules, on local chains that hold the mainnet code of USDC (a proxy) and WETH.
Then repeats the cost per message of amortize.py with these figures. Usage: python tokens.py
"""
import csv
import hashlib
import json
import statistics
from concurrent.futures import ThreadPoolExecutor

from fees import rpc
from measure import OUT, TOOLS, Chain, abi, artifact, cast, committee, keccak, word, write
from testnet_extra import execute, leaf, proof, tree

TOKENS = {"USDC": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "WETH": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"}
SLOT = {"USDC": 9, "WETH": 3}      # storage slot of the balance mapping
IMPLEMENTATION = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3"     # USDC's proxy slot
B, K = 256, 21


def deployed():
    """Code and settings of the two tokens on Ethereum mainnet, read once and kept in results/tokens_mainnet.json."""
    kept = OUT / "tokens_mainnet.json"
    if not kept.exists():
        block = rpc([("eth_blockNumber", [])])[0]
        usdc, weth = TOKENS["USDC"], TOKENS["WETH"]
        slots = [*map(hex, range(SLOT["USDC"])), IMPLEMENTATION]
        got = rpc([("eth_getCode", [usdc, block]), ("eth_getCode", [weth, block])] + [("eth_getStorageAt", [usdc, s, block]) for s in slots])
        logic = "0x" + got[-1][-40:]
        kept.write_text(json.dumps({"block": int(block, 16), "code": {usdc: got[0], weth: got[1], logic: rpc([("eth_getCode", [logic, block])])[0]},
                                    "storage": {usdc: dict(zip(slots, got[2:]))}}, indent=1))
    return json.loads(kept.read_text())


def run(job):
    rules, token, port = job
    code, sel = artifact(TOOLS / "build/out", "TokenBridge.sol", "TokenBridge")
    keys = ["0x" + hashlib.sha256(b"qlink-ecdsa-%d" % i).hexdigest() for i in range(K)]
    owners = [cast("wallet", "address", "--private-key", k) for k in keys]
    release = next(v for k, v in sel.items() if k.startswith("release("))
    balance = lambda who: word(int(who, 16)) + word(SLOT[token])
    c, rows, state = Chain(port, False, rules), [], deployed()
    try:
        for a, x in state["code"].items():
            c.rpc("anvil_setCode", a, x)
        for a, slots in state["storage"].items():
            for k, x in slots.items():
                c.rpc("anvil_setStorageAt", a, "0x" + k[2:].zfill(64), x)
        _, bridge = c.must(None, code + abi(K, ("b", committee(owners))))
        t = TOKENS[token]
        c.rpc("anvil_setStorageAt", t, "0x" + keccak(balance(bridge)).hex(), "0x" + word(10**15).hex())
        people = [int.from_bytes(hashlib.sha256(b"qlink-recipient-%d" % i).digest()[:20], "big") for i in range(128)]
        msgs = [(1, n, 31337, int(bridge, 16), int(t, 16), people[n % 128], 10**6 + n) for n in range(B)]
        levels = tree([leaf(x) for x in msgs])
        root = levels[-1][0]
        m = c.call(bridge, sel["digest(bytes32)"] + root)
        sigs = [bytes.fromhex(cast("wallet", "sign", "--no-hash", "--private-key", k, "0x" + m.hex())[2:]) for k in keys]
        c.must(bridge, sel["submit(bytes32,bytes,bytes)"] + abi(root, ("b", bytes(range(K))), ("b", b"".join(sigs))))
        held = lambda who: int.from_bytes(c.call(t, keccak(b"balanceOf(address)")[:4] + word(who)), "big")
        assert held(int(bridge, 16)) == 10**15 and all(held(p) == 0 for p in people)
        for n, x in enumerate(msgs):
            gas, _ = c.must(bridge, release + execute(root, x, proof(levels, n))[4:])
            rows.append({"rules": rules, "token": token, "message": n, "recipient": "new" if n < 128 else "recurring", "gas_used": gas})
        assert all(held(p) == 2 * 10**6 + 2 * i + 128 for i, p in enumerate(people))
        assert held(int(bridge, 16)) == 10**15 - sum(x[-1] for x in msgs)
        assert c.reverts(bridge, release + execute(root, msgs[0], proof(levels, 0))[4:], keccak(b"Replay()")[:4])
    finally:
        c.proc.kill()
    return rows


def main():
    jobs = [(r, t, 8690 + i) for i, (r, t) in enumerate((r, t) for r in ("osaka", "amsterdam") for t in TOKENS)]
    deployed()
    with ThreadPoolExecutor(4) as pool:
        rows = [x for part in pool.map(run, jobs) for x in part]
    write("execute_token.csv", rows)
    read = lambda name: list(csv.DictReader(open(OUT / name, encoding="utf-8")))
    plain = {(r["rules"], r["recipient"]): [] for r in read("execute_full.csv")}
    for r in read("execute_full.csv"):
        plain[r["rules"], r["recipient"]].append(int(r["gas_used"]))
    out = []
    for token in TOKENS:
        for r in (x for x in read("amortization.csv") if x["executed"] == "256"):
            k = r["rules"], r["recipient"]
            run_gas = statistics.mean(x["gas_used"] for x in rows if (x["rules"], x["recipient"], x["token"]) == (*k, token))
            out.append({"token": token, **{f: r[f] for f in ("rules", "scheme", "recipient", "batches_per_rotation")}, "execute": round(run_gas),
                        "gas_per_message": round(int(r["gas_per_message"]) - statistics.mean(plain[k]) + run_gas)})
    case = lambda r: (r["token"], r["rules"], r["recipient"], r["batches_per_rotation"])
    base = {case(r): r["gas_per_message"] for r in out if r["scheme"] == "ECDSA"}
    for r in out:
        r["times_ecdsa"] = round(r["gas_per_message"] / base[case(r)], 2)
    write("amortization_token.csv", out)
    for r in out:
        print(*r.values())


if __name__ == "__main__":
    main()
