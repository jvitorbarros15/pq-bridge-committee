"""A 21-of-31 quorum on Base, an optimistic rollup: gas on a public node, and the fee including data posted to Ethereum.

The committee is built on a local chain with Base's chain id. Its state (code and storage) is then passed
to a public Base node as an override of eth_estimateGas, so the node runs the real quorum under its own rules;
nothing is published. The data fee comes from the rollup's price oracle, called at one block a day for a year.
Usage: python rollup.py fees, then python rollup.py, then python rollup.py cap
"""
import csv
import hashlib
import json
import statistics
import sys
import time
import urllib.request
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor

from alternatives import FALCON, LMS, MLDSA, STANDARD, bytes_array, falcon_committee, key_of, lms, sign
from measure import CAP, N, OUT, SENDER, TOOLS, Chain, abi, artifact, cast, code_contract, committee, keccak, pairs, word, write
from mldsa65 import Signer
from testnet_extra import execute, leaf, proof, tree

NODE, ID = "https://mainnet.base.org", 8453
ORACLE = "0x420000000000000000000000000000000000000F"
SCHEMES = ["ECDSA", "Falcon-512", "LMS W4 h20", "ML-DSA-44", "ML-DSA-65", "Falcon-1024", "ML-DSA-87"]
T, B = 21, 256
ROOT = hashlib.sha256(b"root-0").digest()
REFERENCE = b"".join(hashlib.sha256(b"reference-%d" % i).digest() for i in range(625))     # 20,000 bytes that do not compress


def rpc(method, *params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    for wait in (2, 10, 30, 0):
        try:
            r = json.load(urllib.request.urlopen(urllib.request.Request(NODE, body, {"content-type": "application/json", "user-agent": "gas-benchmark"}), timeout=60))
            return r["result"] if "result" in r else r["error"]
        except OSError as e:
            err = f"{e} {getattr(e, 'read', bytes)()[:200]}"
        time.sleep(wait)
    return {"message": err}


def ecdsa_keys():
    keys = ["0x" + hashlib.sha256(b"qlink-ecdsa-%d" % i).hexdigest() for i in range(N)]
    return keys, [cast("wallet", "address", "--private-key", k) for k in keys]


class Local:
    """One bridge per scheme on a local chain, with every contract and the storage slots each quorum reads."""

    def __init__(self, c, keys, owners):
        self.c, self.bridge, self.uses, own = c, {}, {}, TOOLS / "build/out"
        hexfile = lambda p: bytes.fromhex((TOOLS / p).read_text().strip().replace("0x", ""))
        helper = hexfile("src/falcon8/test/f1600_zknox.hex")
        _, h = c.must(None, b"\x61" + len(helper).to_bytes(2, "big") + bytes.fromhex("80600a5f395ff3") + helper)
        _, zh = c.must(None, hexfile("src/zknox/test/f1600_65_init.hex"))
        for s in SCHEMES:
            used = []
            if s == "ECDSA":
                code, args = artifact(own, "Bridge.sol", "EcdsaBridge")[0], abi(T, ("b", committee(owners)))
            elif s in LMS:
                code, args = artifact(own, "Lms.sol", "LmsBridge")[0], abi(T, ("b", bytes_array(keys[s])), 12 + 32 * (lms.LMOTS[LMS[s]][2] + 1) + 640)
            else:
                folder, name = ("falcon8", FALCON[s][1]) if s in FALCON else ("zknox", MLDSA[s][0] if s in MLDSA else "ZKNOX_dilithium65")
                _, v = c.must(None, artifact(TOOLS / f"src/{folder}/out", name + ".sol", name)[0] + abi(h if s in FALCON else zh))
                parts = MLDSA[s][1] if s in MLDSA else 2 if s == "ML-DSA-65" else 1
                size = len(keys[s][0]) // parts
                made = [[c.must(None, code_contract(k[j * size : j * size + size]))[1] for j in range(parts)] for k in keys[s]]
                used = [v, h if s in FALCON else zh] + [a for m in made[:T] for a in m]
                if s in FALCON:
                    code = artifact(own, "Falcon.sol", "FalconBridge")[0]
                    args = abi(T, ("b", falcon_committee([(keccak(k), m[0]) for k, m in zip(keys[s], made)])), v, 2 * FALCON[s][0])
                elif s in MLDSA:
                    code = artifact(own, "MlDsa.sol", "MlDsaBridge")[0]
                    args = abi(T, ("b", committee([a for m in made for a in m])), v, parts * size, Signer.SIZES[s][1], parts)
                else:
                    code, args = artifact(own, "Bridge.sol", "ZknoxBridge")[0], abi(T, ("b", pairs(made)), v, 0)
            _, self.bridge[s] = c.must(None, code + args)
            self.uses[s] = [self.bridge[s], *used]

    def override(self, s, data):
        """Code and storage of every contract the call touches, from a trace on the local chain."""
        call = {"from": SENDER, "to": self.bridge[s], "data": "0x" + data.hex(), "gas": hex(10**9)}
        seen = self.c.rpc("debug_traceCall", call, "latest", {"tracer": "prestateTracer"})
        state = {}
        for a in {*map(str.lower, seen), *map(str.lower, self.uses[s])}:
            code = self.c.rpc("eth_getCode", a, "latest")
            if len(code) > 2:
                state[a] = {"code": code}
                slots = seen.get(a, {}).get("storage", {})
                if slots:
                    state[a]["state"] = {k: "0x" + self.c.rpc("eth_getStorageAt", a, k, "latest")[2:].zfill(64) for k in slots}
        return state


def on_base(to, data, state):
    r = rpc("eth_estimateGas", {"from": SENDER, "to": to, "data": "0x" + data.hex()}, "latest", state)
    return (int(r, 16), "") if isinstance(r, str) else ("", (r["message"] + " " + str(r.get("data", "")))[:120].strip())


def l1_fee(data, block):
    """Data fee in wei. 110 bytes of a hash stand for the rest of the unsigned transaction."""
    rest = b"".join(hashlib.sha256(b"tx-%d" % i).digest() for i in range(4))[:110]
    r = rpc("eth_call", {"to": ORACLE, "data": "0x" + (keccak(b"getL1Fee(bytes)")[:4] + abi(("b", rest + data))).hex(), "gas": hex(10**9)}, block)
    assert isinstance(r, str), r
    return int(r, 16)


def main():
    pq = [s for s in SCHEMES if s != "ECDSA"]
    sel = artifact(TOOLS / "build/out", "Bridge.sol", "EcdsaBridge")[1]
    secrets, owners = ecdsa_keys()
    c = Chain(8695, False)
    try:
        c.rpc("anvil_setChainId", ID)
        with ProcessPoolExecutor(6) as pool:
            made = list(pool.map(key_of, [(s, i) for s in pq for i in range(N)]))
            keys = {s: [k for k, _ in made[j * N : j * N + N]] for j, s in enumerate(pq)}
            at = Local(c, keys, owners)
            digest = {s: c.call(at.bridge[s], sel["digest(bytes32)"] + ROOT) for s in SCHEMES}
            signed = list(pool.map(sign, [(s, i, [digest[s]]) for s in pq for i in range(T)]))
        sigs = {s: [x[0] for x in signed[j * T : j * T + T]] for j, s in enumerate(pq)}
        sigs["ECDSA"] = [bytes.fromhex(cast("wallet", "sign", "--no-hash", "--private-key", k, "0x" + digest["ECDSA"].hex())[2:]) for k in secrets[:T]]
        rows, calls = [], {}
        for s in SCHEMES:
            data = calls[s] = sel["submit(bytes32,bytes,bytes)"] + abi(ROOT, ("b", bytes(range(T))), ("b", b"".join(sigs[s])))
            bad = bytearray(data)
            bad[-40 if len(sigs[s][-1]) % 32 == 0 else -(40 + -len(b"".join(sigs[s])) % 32)] ^= 1
            state, b = at.override(s, data), at.bridge[s]
            snap = c.rpc("evm_snapshot")
            _, local, _ = c.send(b, data)
            c.rpc("evm_revert", snap)
            gas, error = on_base(b, data, state)
            _, refused = on_base(b, bytes(bad), state)
            rows.append({"scheme": s, "signatures": T, "calldata_bytes": len(data), "gas_local": local, "gas_base_estimate": gas, "error": error, "altered_signature": refused or "ACCEPTED"})
            print(rows[-1], len(state), "contracts", flush=True)
        msgs = [(1, n, ID, int(at.bridge["ECDSA"], 16), 0xE0, int.from_bytes(hashlib.sha256(b"qlink-recipient-%d" % n).digest()[:20], "big"), 10**6 + n) for n in range(B)]
        levels = tree([leaf(x) for x in msgs])
        message = execute(levels[-1][0], msgs[0], proof(levels, 0))
    finally:
        c.proc.kill()
    write("rollup_quorum.csv", rows)
    newest = int(rows_of("rollup_fees.csv")[0]["block"])
    payloads = {"reference": REFERENCE, **calls, "message": message, "Falcon-512 key": code_contract(keys["Falcon-512"][0]),
                "ML-DSA-65 half key": code_contract(keys["ML-DSA-65"][0][:19056])}
    fee = {k: l1_fee(v, hex(newest)) for k, v in payloads.items()}
    write("rollup_data_fee.csv", [{"transaction": k, "data_fee_wei": v, "relative_to_reference": round(v / fee["reference"], 4)} for k, v in fee.items()])
    summary(rows, fee)


def rows_of(name):
    return list(csv.DictReader(open(OUT / name, encoding="utf-8")))


def cap():
    """The node's own answer to a call that burns more than any transaction may use."""
    burner = "0x" + "aa" * 20
    r = rpc("eth_estimateGas", {"from": SENDER, "to": burner, "data": "0x"}, "latest", {burner: {"code": "0x5b5f56"}})
    assert str(CAP) in str(r), r
    return r["message"]


def limit():
    """ML-DSA-87 at growing sizes on Base, each with the same call carrying one altered signature, next to the node's own cap."""
    global SCHEMES
    SCHEMES = [s := "ML-DSA-87"]
    sel = artifact(TOOLS / "build/out", "Bridge.sol", "EcdsaBridge")[1]
    c, rows = Chain(8695, False), []
    try:
        c.rpc("anvil_setChainId", ID)
        with ProcessPoolExecutor(6) as pool:
            keys = {s: [k for k, _ in pool.map(key_of, [(s, i) for i in range(N)])]}
            at = Local(c, keys, [])
            digest = c.call(at.bridge[s], sel["digest(bytes32)"] + ROOT)
            sigs = [x[0] for x in pool.map(sign, [(s, i, [digest]) for i in range(T)])]
        for k in range(16, T + 1):
            pack = lambda x: sel["contribute(bytes32,bytes,bytes)"] + abi(ROOT, ("b", bytes(range(k))), ("b", b"".join(x)))
            data, bad = pack(sigs[:k]), pack([sigs[0][:100] + bytes([sigs[0][100] ^ 1]) + sigs[0][101:], *sigs[1:k]])
            snap = c.rpc("evm_snapshot")
            _, local, _ = c.send(at.bridge[s], data)
            c.rpc("evm_revert", snap)
            state = at.override(s, data)
            gas, error = on_base(at.bridge[s], data, state)
            rows.append({"scheme": s, "signatures": k, "gas_local": local, "gas_base_estimate": gas, "error": error, "altered_signature": on_base(at.bridge[s], bad, state)[1] or "ACCEPTED"})
            print(rows[-1], flush=True)
    finally:
        c.proc.kill()
    rows.append({"scheme": "endless loop", "signatures": "", "gas_local": "", "gas_base_estimate": "", "error": cap(), "altered_signature": ""})
    write("rollup_cap.csv", rows)


def fees():
    """Base fee and data fee of the reference bytes, about once a day for a year. Block times changed, so days are interpolated."""
    head = int(rpc("eth_blockNumber"), 16) - 100
    header = lambda n: rpc("eth_getBlockByNumber", hex(n), False)
    now, grid = int(header(head)["timestamp"], 16), {}
    lo, hi = 1, head
    while hi - lo > 1000:           # a block a year ago
        mid = (lo + hi) // 2
        lo, hi = (mid, hi) if int(header(mid)["timestamp"], 16) < now - 365 * 86400 else (lo, mid)
    with ThreadPoolExecutor(4) as pool:
        points = [lo + (head - lo) * i // 60 for i in range(61)]
        times = [int(x["timestamp"], 16) for x in pool.map(header, points)]
        blocks = []
        for d in range(365):
            t = now - 86400 * d
            i = max(k for k in range(60) if times[k] <= t)
            blocks.append(min(head, round(points[i] + (points[i + 1] - points[i]) * (t - times[i]) / (times[i + 1] - times[i]))))
        found = list(pool.map(header, blocks))
        data = list(pool.map(lambda n: l1_fee(REFERENCE, hex(n)), blocks))
    write("rollup_fees.csv", [{"block": n, "timestamp": int(h["timestamp"], 16), "gas_limit": int(h["gasLimit"], 16), "base_fee_wei": int(h["baseFeePerGas"], 16),
                               "data_fee_reference_wei": f} for n, h, f in zip(blocks, found, data)])


def summary(rows, fee):
    days, out = [(int(r["base_fee_wei"]), int(r["data_fee_reference_wei"])) for r in rows_of("rollup_fees.csv")], []
    for r in (r for r in rows if r["gas_base_estimate"]):
        size = fee[r["scheme"]] / fee["reference"]
        total = [(int(r["gas_base_estimate"]) * b + size * d, size * d) for b, d in days]
        share = sorted(d / t for t, d in total)
        out.append({"scheme": r["scheme"], "median_fee_eth": statistics.median(t for t, _ in total) / 1e18, "data_share_median": round(statistics.median(share), 4),
                    "data_share_p95": round(share[int(0.95 * len(share))], 4), "data_share_max": round(share[-1], 4)})
    base = next(x["median_fee_eth"] for x in out if x["scheme"] == "ECDSA")
    for x in out:
        x["times_ecdsa"] = round(x["median_fee_eth"] / base, 1)
        print(x)
    write("rollup_summary.csv", out)


if __name__ == "__main__":
    if sys.argv[1:] == ["fees"]:
        cap()
        fees()
    elif sys.argv[1:] == ["cap"]:
        limit()
    else:
        main()
