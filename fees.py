"""Base fees on Ethereum mainnet, one block a day for a year, from a public node. Usage: python fees.py"""
import json
import statistics
import urllib.request

from measure import OUT, write

URL = "https://ethereum-rpc.publicnode.com"
DAY = 7200      # 12-second slots


def rpc(calls):
    body = json.dumps([{"jsonrpc": "2.0", "id": i, "method": m, "params": p} for i, (m, p) in enumerate(calls)]).encode()
    req = urllib.request.Request(URL, body, {"content-type": "application/json", "user-agent": "gas-benchmark"})
    return [x["result"] for x in sorted(json.load(urllib.request.urlopen(req, timeout=30)), key=lambda x: x["id"])]


def main():
    head = int(rpc([("eth_blockNumber", [])])[0], 16)
    numbers, rows = [head - DAY * i for i in range(365)], []
    for i in range(0, 365, 20):
        for b in rpc([("eth_getBlockByNumber", [hex(n), False]) for n in numbers[i : i + 20]]):
            rows.append({"block": int(b["number"], 16), "timestamp": int(b["timestamp"], 16), "base_fee_wei": int(b["baseFeePerGas"], 16), "gas_limit": int(b["gasLimit"], 16)})
    write("base_fees.csv", rows)
    fees = sorted(r["base_fee_wei"] for r in rows)
    print("median gwei", statistics.median(fees) / 1e9, "p95", fees[int(0.95 * len(fees))] / 1e9, "max", fees[-1] / 1e9, "limit now", rows[0]["gas_limit"], "days", (rows[0]["timestamp"] - rows[-1]["timestamp"]) / 86400)


if __name__ == "__main__":
    main()
