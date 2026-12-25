"""How many signatures the three bridges of bridges.py really check per delivery, from the calldata of sampled deliveries.

minimum: the fewest members whose weight reaches the threshold of the committee in force, from the logs.
checked: signatures the contract checks before it stops, in delivery transactions spread evenly over the year;
transactions that reach the bridge through another contract are skipped. Usage: python quorums.py, after bridges.py
"""
import json
import statistics
import time
import urllib.request
from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor

from bridges import SOURCES, TOOLS, array, words
from measure import OUT, write

SAMPLE = {"Axelar": 120, "Injective": 1800, "Wormhole": 120}     # most Injective deliveries go through a relayer's contract
POWER = 2863311530                  # Injective's constant: a quorum holds more than this share of 2**32
WORMHOLE = 19 * 2 // 3 + 1          # the core contract's rule for its 19 guardians

NODES = ["https://ethereum-rpc.publicnode.com", "https://eth.drpc.org"]


def transaction(h):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionByHash", "params": [h]}).encode()
    for wait in (1, 5, 0):
        for url in NODES:
            try:
                r = json.load(urllib.request.urlopen(urllib.request.Request(url, body, {"content-type": "application/json", "user-agent": "gas-benchmark"}), timeout=10))
                if r.get("result"):
                    return r["result"]
            except OSError:
                pass
        time.sleep(wait)
    raise RuntimeError(f"no node returned {h}")


def committee(name, log):
    w = words(log["data"])
    return (array(w, 2, 1), w[4]) if name == "Axelar" else (array(w, 0, 4), POWER + 1)


def reach(weights, threshold):
    total = 0
    for k, x in enumerate(weights, 1):
        total += x
        if total >= threshold:
            return k
    return None


def checked(name, tx):
    """Signatures checked, or None if the call is not a plain delivery to the bridge."""
    if (tx["to"] or "").lower() != SOURCES[name][1][0].lower():
        return None
    data = bytes.fromhex(tx["input"][10:])
    w = lambda b, i: int.from_bytes(b[32 * i : 32 * i + 32], "big")
    part = lambda b, i: b[w(b, i) + 32 : w(b, i) + 32 + int.from_bytes(b[w(b, i) : w(b, i) + 32], "big")]
    if name == "Wormhole":          # one VAA: version, set index, number of signatures
        return part(data, 0)[5]
    if name == "Axelar":            # abi.encode(bytes data, bytes proof), proof = (operators, weights, threshold, signatures)
        proof = part(part(data, 0), 1)
        return int.from_bytes(proof[w(proof, 3) : w(proof, 3) + 32], "big")
    valset = data[w(data, 0) :]     # (validators, powers, ...), then arrays v, r, s; v = 0 marks a missing signature
    items = lambda b, i: [int.from_bytes(b[w(b, i) + 32 * j : w(b, i) + 32 * j + 32], "big") for j in range(1, 1 + int.from_bytes(b[w(b, i) : w(b, i) + 32], "big"))]
    powers, v, total, count = items(valset, 1), items(data, 1), 0, 0
    for p, x in zip(powers, v):
        if x:
            total, count = total + p, count + 1
            if total > POWER:
                return count
    return None


def main():
    logs = [x for p in map(json.loads, open(TOOLS / "build/bridge_logs.jsonl")) for x in p["logs"]]
    rows = []
    for name, (change, delivery) in SOURCES.items():
        pick = lambda key: sorted((x for x in logs if x["address"].lower() == key[0].lower() and x["topics"][0] == key[1]), key=lambda x: int(x["blockNumber"], 16))
        sets = [(int(x["blockNumber"], 16), *committee(name, x)) for x in pick(change)] if change else []
        least = {b: reach(sorted(weights, reverse=True), t) for b, weights, t in sets}
        starts = sorted(least)
        found = {x["transactionHash"]: int(x["blockNumber"], 16) for x in pick(delivery)}
        in_force = lambda b: least[starts[bisect_right(starts, b) - 1]] if starts and b >= starts[0] else "" if starts else WORMHOLE
        txs = list(found)
        chosen = [txs[len(txs) * i // SAMPLE[name]] for i in range(SAMPLE[name])]
        with ThreadPoolExecutor(6) as pool:
            for h, tx in zip(chosen, pool.map(transaction, chosen)):
                n = checked(name, tx)
                if n is not None:
                    rows.append({"bridge": name, "block": found[h], "transaction": h, "minimum": in_force(found[h]), "checked": n})
        mine = [r for r in rows if r["bridge"] == name]
        seen = sorted(r["checked"] for r in mine)
        gap = [r["checked"] - r["minimum"] for r in mine if r["minimum"] != ""]
        weighted = [in_force(b) for b in found.values() if in_force(b) != ""]
        print(name, len(mine), "sampled; checked mean", round(statistics.mean(seen), 2), "range", seen[0], seen[-1],
              "| above minimum: mean", round(statistics.mean(gap), 2), "range", min(gap), max(gap), "| minimum over all deliveries", round(statistics.mean(weighted), 2))
    write("bridge_quorums.csv", rows)


if __name__ == "__main__":
    main()
