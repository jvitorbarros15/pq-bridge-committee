"""How often three deployed bridges replace committee keys on Ethereum, and how much they deliver in between.

One year of event logs ending at the newest block of base_fees.csv, from a public node.
Axelar and Injective emit one event per delivered command or batch and list each new committee.
Wormhole logs no event for a new guardian set, so its changes come from a binary search on the set index
in past states. Its token bridge emits one TransferRedeemed per delivered transfer; other Wormhole
deliveries leave no common event, so its deliveries are a lower bound.
A key counts as new if no earlier committee in the period held it. Usage: python bridges.py
The logs are kept in tools/build/bridge_logs.jsonl, so a second run only repeats the analysis.
"""
import csv
import json
import statistics
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from measure import OUT, TOOLS, keccak, write

URL = "https://rpc.mevblocker.io"
STEP = 10_000
topic = lambda s: "0x" + keccak(s.encode()).hex()
AXELAR, INJECTIVE = "0x4F4495243837681061C4743b74B3eEdf548D56A5", "0xF955C57f9EA9Dc8781965FEaE0b6A2acE2BAD6f3"
CORE, TOKEN = "0x98f3c9e6E3fAce36bAAd05FE09d375Ef1464288B", "0x3ee18B2214AFF97000D974cf647E7C347E8fa585"
SOURCES = {     # (address, event) of committee changes and of deliveries
    "Axelar": ((AXELAR, topic("OperatorshipTransferred(bytes)")), (AXELAR, topic("Executed(bytes32)"))),
    "Injective": ((INJECTIVE, topic("ValsetUpdatedEvent(uint256,uint256,uint256,address,address[],uint256[])")),
                  (INJECTIVE, topic("TransactionBatchExecutedEvent(uint256,address,uint256)"))),
    "Wormhole": (None, (TOKEN, topic("TransferRedeemed(uint16,bytes32,uint64)"))),
}


def rpc(method, *params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(URL, body, {"content-type": "application/json", "user-agent": "gas-benchmark"})
    for wait in (5, 30, 60, 0):
        try:
            r = json.load(urllib.request.urlopen(req, timeout=30))
            if "result" in r:
                return r["result"]
            err = r["error"]
        except OSError as e:
            err = e
        time.sleep(wait)
    raise RuntimeError(f"{method}: {err}")


def words(data):
    b = bytes.fromhex(data[2:])
    return [int.from_bytes(b[i : i + 32], "big") for i in range(0, len(b), 32)]


def array(w, base, head):
    at = base + w[base + head] // 32
    return w[at + 1 : at + 1 + w[at]]


def core(signature, block, *args):
    data = keccak(signature.encode())[:4] + b"".join(x.to_bytes(32, "big") for x in args)
    return words(rpc("eth_call", {"to": CORE, "data": "0x" + data.hex()}, hex(block)))


def guardian_changes(lo, hi):
    """Blocks in (lo, hi] at which the index of the guardian set grew, by bisection."""
    a, b = (core("getCurrentGuardianSetIndex()", x)[0] for x in (lo, hi))
    if a == b:
        return []
    if hi - lo == 1:
        return [hi]
    mid = (lo + hi) // 2
    return guardian_changes(lo, mid) + guardian_changes(mid, hi)


def guardians(block):
    return array(core("getGuardianSet(uint32)", block, core("getCurrentGuardianSetIndex()", block)[0]), 1, 0)


def members(name, log):
    """Committee keys (as addresses) installed by a log."""
    if name == "Axelar":        # bytes holding abi.encode(address[] operators, uint256[] weights, uint256 threshold)
        return array(words(log["data"]), 2, 0)
    return array(words(log["data"]), 0, 3)      # eventNonce, rewardAmount, rewardToken, validators, powers


def main():
    days = list(csv.DictReader(open(OUT / "base_fees.csv", encoding="utf-8")))
    last, first = int(days[0]["block"]), int(days[-1]["block"])
    spans = [(a, min(a + STEP - 1, last)) for a in range(first, last + 1, STEP)]
    wanted = sorted({k[0] for pair in SOURCES.values() for k in pair if k})
    topics = sorted({k[1] for pair in SOURCES.values() for k in pair if k})
    get = lambda s: rpc("eth_getLogs", {"address": wanted, "topics": [topics], "fromBlock": hex(s[0]), "toBlock": hex(s[1])})
    kept = TOOLS / "build/bridge_logs.jsonl"
    have = {json.loads(line)["from"] for line in open(kept)} if kept.exists() else set()
    slim = lambda x: {k: x[k] for k in ("address", "topics", "data", "blockNumber", "transactionHash")}
    with ThreadPoolExecutor(2) as pool, open(kept, "a") as f:       # two at a time: the node bans faster clients
        missing = [s for s in spans if s[0] not in have]
        for s, part in zip(missing, pool.map(get, missing)):
            f.write(json.dumps({"from": s[0], "logs": [slim(x) for x in part]}) + "\n")
            f.flush()
    starts = {a for a, _ in spans}
    logs = [x for p in map(json.loads, open(kept)) if p["from"] in starts for x in p["logs"]]
    print(len(logs), "logs in blocks", first, last)
    rotations, summary = [], []
    for name, (change, delivery) in SOURCES.items():
        pick = lambda k: [x for x in logs if x["address"].lower() == k[0].lower() and x["topics"][0] == k[1]]
        done = pick(delivery)
        if name == "Wormhole":
            at = guardian_changes(first, last)
            sets, prev = [guardians(b) for b in at], set(guardians(first))
        else:
            changes = pick(change)
            at, sets, prev = [int(x["blockNumber"], 16) for x in changes], [members(name, x) for x in changes], None
        seen = set(prev or sets[0])
        per_tx = Counter(x["transactionHash"] for x in done)
        when = {x["transactionHash"]: int(x["blockNumber"], 16) for x in done}
        for i, s in enumerate(sets):
            hi = at[i + 1] if i + 1 < len(sets) else last + 1
            txs = [h for h, b in when.items() if at[i] <= b < hi]
            rotations.append({"bridge": name, "block": at[i], "day": round((at[i] - first) / 7200, 2), "members": len(s),
                              "changed": "" if prev is None else len(set(s) - prev), "never_seen": "" if prev is None else len(set(s) - seen),
                              "deliveries_until_next": len(txs), "messages_until_next": sum(per_tx[h] for h in txs)})
            seen |= set(s)
            prev = set(s)
        mine = [r for r in rotations if r["bridge"] == name]
        gaps = [b - a for a, b in zip(at, at[1:])]
        sizes = sorted(per_tx.values())
        known = [r for r in mine if r["changed"] != ""]
        summary.append({"bridge": name, "first_block": first, "last_block": last, "committee_updates": len(sets),
                        "updates_with_new_key": sum(r["never_seen"] > 0 for r in known), "new_keys": sum(r["never_seen"] for r in known),
                        "members_now": len(sets[-1]) if sets else "", "median_days_between": round(statistics.median(gaps) / 7200, 2) if gaps else "",
                        "delivery_transactions": len(per_tx), "messages": sum(sizes),
                        "messages_per_delivery_mean": round(sum(sizes) / len(sizes), 2) if sizes else "", "messages_per_delivery_max": sizes[-1]})
    write("bridge_rotations.csv", rotations)
    write("bridge_activity.csv", summary)
    for r in summary:
        print(r)


if __name__ == "__main__":
    main()
