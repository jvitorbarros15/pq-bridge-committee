"""The 21-of-21 quorums of the paper in real Sepolia transactions, from a throwaway wallet.

python testnet.py wallet     create the wallet (once) and print its address and balance
python testnet.py rehearse   run every transaction on a local fork of Sepolia; nothing is published
python testnet.py send       publish the same transactions; can be stopped and started again
"""
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from alternatives import FALCON, LMS, MLDSA, bytes_array, falcon_committee, key_of, lms, sign
from bind import corrupt
from measure import CAP, TOOLS, Signer, abi, artifact, cast, code_contract, committee, keccak, pairs, write

PUBLIC = "https://ethereum-sepolia-rpc.publicnode.com"
HOME = Path(os.environ.get("PQ_TESTNET", "C:/dev/qlink-tools/testnet"))  # wallet and logs: outside the repository and synced folders
CHAIN_ID, K = 11155111, 21
TIP, MAX_FEE = 10**6, 5 * 10**7     # wei per gas; 0.05 gwei is the most this script ever offers
BOND, WINDOW = 1000, 900
SCHEMES = ["ECDSA", "Falcon-512", "Falcon-1024", "LMS W4 h20", "ML-DSA-44", "ML-DSA-65"]


def key():
    return (HOME / "key").read_text().strip()


def address():
    return cast("wallet", "address", "--private-key", key())


def rlp(x):
    if isinstance(x, int):
        x = x.to_bytes((x.bit_length() + 7) // 8, "big")
    body = b"".join(map(rlp, x)) if isinstance(x, list) else x
    if isinstance(x, bytes) and len(x) == 1 and x[0] < 128:
        return x
    base = 0xC0 if isinstance(x, list) else 0x80
    if len(body) < 56:
        return bytes([base + len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(size)]) + size + body


def hash_large(data):
    out = subprocess.run([str(TOOLS / "foundry/cast.exe"), "keccak"], input="0x" + data.hex(), check=True, capture_output=True, text=True)
    return bytes.fromhex(out.stdout.strip()[2:])


def clean(code):
    """Zeroes the metadata hashes: they commit to local paths. Sizes and gas stay the same."""
    return re.sub(rb"(\xa2dipfsX\x22\x12\x20).{32}(dsolcC)", lambda m: m[1] + bytes(32) + m[2], code, flags=re.S)


class Wallet:
    def __init__(self, url, log, expected=None):
        self.url, self.log, self.expected = url, log, expected or {}
        self.done = json.loads(log.read_text()) if log.exists() else {}
        assert int(self.rpc("eth_chainId"), 16) == CHAIN_ID
        self.me = address()

    def rpc(self, method, *params):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        for attempt in range(6):
            try:
                req = urllib.request.Request(self.url, body, {"content-type": "application/json", "user-agent": "curl/8"})
                r = json.load(urllib.request.urlopen(req, timeout=60))
                break
            except OSError:
                if attempt == 5:
                    raise
                time.sleep(2 ** attempt)
        if "error" in r:
            raise RuntimeError(json.dumps(r["error"])[:300])
        return r["result"]

    def save(self):
        self.log.write_text(json.dumps(self.done, indent=1))

    def signed(self, nonce, to, data, gas, value):
        base = int(self.rpc("eth_getBlockByNumber", "latest", False)["baseFeePerGas"], 16)
        fee = 3 * base + TIP
        assert fee <= MAX_FEE, f"base fee is {base} wei; wait for a cheaper moment"
        tx = [CHAIN_ID, nonce, TIP, fee, gas, bytes.fromhex(to[2:]) if to else b"", value, data, []]
        sig = bytes.fromhex(cast("wallet", "sign", "--no-hash", "--private-key", key(), "0x" + hash_large(b"\x02" + rlp(tx)).hex())[2:])
        tx += [sig[64] - 27, int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big")]
        return "0x02" + rlp(tx).hex()

    def send(self, jobs):
        """jobs: (label, to, data, gas limit or None, value). Returns the receipts, all successful."""
        out = []
        for at in range(0, len(jobs), 6):
            part = jobs[at : at + 6]
            for label, to, data, gas, value in part:
                if label not in self.done:
                    gas = gas or (self.expected[label] * 11 // 10 + 100_000 if self.expected else 100_000_000)
                    self.done[label] = {"nonce": len(self.done), "raw": self.signed(len(self.done), to, data, gas, value)}
                    self.save()
            for label, *_ in part:
                d = self.done[label]
                if "receipt" not in d:
                    try:
                        d["hash"] = self.rpc("eth_sendRawTransaction", d["raw"])
                    except RuntimeError as e:
                        if not re.search("known|nonce too low|already", str(e)):
                            raise
                        d["hash"] = "0x" + hash_large(bytes.fromhex(d["raw"][2:])).hex()
                    self.save()
            for label, *_ in part:
                d = self.done[label]
                for _ in range(300):
                    if "receipt" in d:
                        break
                    r = self.rpc("eth_getTransactionReceipt", d["hash"])
                    if r:
                        d["receipt"] = {k: r[k] for k in ("status", "gasUsed", "blockNumber", "contractAddress", "effectiveGasPrice")}
                        self.save()
                        print(label, int(r["gasUsed"], 16), d["hash"], flush=True)
                    else:
                        time.sleep(0.1 if "127.0.0.1" in self.url else 4)
                assert d["receipt"]["status"] == "0x1", (label, "failed or not mined")
                out.append(d["receipt"])
        return out

    def deploy(self, *jobs):
        return [r["contractAddress"] for r in self.send([(label, None, clean(data), None, 0) for label, data in jobs])]

    def call(self, to, data):
        return bytes.fromhex(self.rpc("eth_call", {"from": self.me, "to": to, "data": "0x" + data.hex(), "gas": hex(CAP)}, "latest")[2:])

    def reverts(self, to, data, error):
        try:
            self.call(to, data)
        except RuntimeError as e:
            return error.hex() in str(e)
        return False


def run(w):
    own, zk = TOOLS / "build/out", TOOLS / "src/zknox"
    code = lambda file, name, root=own: artifact(root, file + ".sol", name)[0]
    text = lambda p: bytes.fromhex(p.read_text().strip().replace("0x", ""))
    checks, root = {}, hashlib.sha256(b"root-0").digest()
    with ProcessPoolExecutor(6) as pool:
        pq = SCHEMES[1:]
        made = list(pool.map(key_of, [(s, i) for s in pq for i in range(K)]))
        keys = {s: [k for k, _ in made[j * K : j * K + K]] for j, s in enumerate(pq)}
        pk0 = made[pq.index("ML-DSA-65") * K][1]
        ec = ["0x" + hashlib.sha256(b"qlink-ecdsa-%d" % i).hexdigest() for i in range(K)]

        raw = text(TOOLS / "src/falcon8/test/f1600_zknox.hex")
        fh, zh = w.deploy(("Keccak helper, Falcon", b"\x61" + len(raw).to_bytes(2, "big") + bytes.fromhex("80600a5f395ff3") + raw),
                          ("Keccak helper, ML-DSA", text(zk / "test/f1600_65_init.hex")))
        verifiers = {s: (name, TOOLS / "src/falcon8/out", fh) for s, (_, name) in FALCON.items()}
        verifiers |= {"ML-DSA-44": (MLDSA["ML-DSA-44"][0], zk / "out", zh), "ML-DSA-65": ("ZKNOX_dilithium65", zk / "out", zh)}
        v = dict(zip(verifiers, w.deploy(*[(f"{s} verifier", code(n, n, r) + abi(h)) for s, (n, r, h) in verifiers.items()])))

        def store(s, parts):
            size = len(keys[s][0]) // parts
            a = w.deploy(*[(f"{s} key {i} part {j}", code_contract(k[j * size : j * size + size])) for i, k in enumerate(keys[s]) for j in range(parts)])
            return [a[i : i + parts] for i in range(0, len(a), parts)]

        code_of = {s: store(s, 2 if s == "ML-DSA-65" else 1) for s in pq if s not in LMS}
        listed = {s: falcon_committee([(keccak(k), a) for k, (a,) in zip(keys[s], code_of[s])]) for s in FALCON}
        owners = [cast("wallet", "address", "--private-key", k) for k in ec]
        init = {"ECDSA": code("Bridge", "EcdsaBridge") + abi(K, ("b", committee(owners))),
                **{s: code("Falcon", "FalconBridge") + abi(K, ("b", listed[s]), v[s], 2 * FALCON[s][0]) for s in FALCON},
                "LMS W4 h20": code("Lms", "LmsBridge") + abi(K, ("b", bytes_array(keys["LMS W4 h20"])), 12 + 32 * (lms.LMOTS[LMS["LMS W4 h20"]][2] + 1) + 640),
                "ML-DSA-44": code("MlDsa", "MlDsaBridge") + abi(K, ("b", committee([a for (a,) in code_of["ML-DSA-44"]])), v["ML-DSA-44"], len(keys["ML-DSA-44"][0]), Signer.SIZES["ML-DSA-44"][1], 1),
                "ML-DSA-65": code("Bridge", "ZknoxBridge") + abi(K, ("b", pairs(code_of["ML-DSA-65"])), v["ML-DSA-65"], 0)}
        bridge = dict(zip(SCHEMES, w.deploy(*[(f"{s} bridge", init[s]) for s in SCHEMES])))

        sel = artifact(own, "Bridge.sol", "EcdsaBridge")[1]
        m = {s: w.call(bridge[s], sel["digest(bytes32)"] + root) for s in SCHEMES}
        flat = [x[0] for x in pool.map(sign, [(s, i, [m[s]]) for s in pq for i in range(K)])]
        sigs = {s: flat[j * K : j * K + K] for j, s in enumerate(pq)}
        sigs["ECDSA"] = [bytes.fromhex(cast("wallet", "sign", "--no-hash", "--private-key", k, "0x" + m["ECDSA"].hex())[2:]) for k in ec]
        submit = lambda sg: sel["submit(bytes32,bytes,bytes)"] + abi(root, ("b", bytes(range(K))), ("b", b"".join(sg)))
        bad = keccak(b"BadSignature()")[:4]
        for s in SCHEMES:
            if f"{s} quorum" not in w.done:
                last = sigs[s][-1]
                checks[f"{s}: one flipped bit is refused"] = w.reverts(bridge[s], submit(sigs[s][:-1] + [last[:40] + bytes([last[40] ^ 1]) + last[41:]]), bad)
        w.send([(f"{s} quorum", bridge[s], submit(sigs[s]), CAP, 0) for s in SCHEMES])
        for s in SCHEMES:
            checks[f"{s}: root accepted"] = int.from_bytes(w.call(bridge[s], sel["accepted(bytes32)"] + root), "big") == 1

        reg_code, rs = artifact(own, "KeyRegistry.sol", "KeyRegistry")
        good = code_of["ML-DSA-65"][0]
        reg, half = w.deploy(("Key registry", reg_code + abi(BOND, WINDOW)), ("wrong key part 0", code_contract(corrupt(keys["ML-DSA-65"][0], 0)[:19056])))
        claim = lambda pair: rs["register(bytes,address,address)"] + abi(("b", pk0), *pair)
        w.send([("register a correct key", reg, claim(good), None, BOND), ("register a wrong key", reg, claim((half, good[1])), None, BOND)])
        challenge = lambda pair: rs["challenge(address,address,bytes,uint256)"] + abi(*pair, ("b", pk0), 0)
        if "challenge the wrong key" not in w.done:
            checks["a correct key cannot be challenged"] = w.reverts(reg, challenge(good), keccak(b"PartIsCorrect()")[:4])
        w.send([("challenge the wrong key", reg, challenge((half, good[1])), None, 0)])
        if w.expected and "finalize the correct key" not in w.done:
            print("waiting for the challenge window", flush=True)
            time.sleep(WINDOW + 30)
        elif not w.expected:
            w.rpc("evm_increaseTime", WINDOW + 1)
            w.rpc("evm_mine")
        w.send([("finalize the correct key", reg, rs["finalize(bytes32,address,address)"] + abi(keccak(pk0), *good), None, 0)])
        checks["the registry returns the correct key"] = w.call(reg, rs["keyOf(bytes32)"] + keccak(pk0))[-20:].hex() == good[1][2:].lower()
    print(json.dumps(checks, indent=1))
    assert all(checks.values())
    return checks


def main(mode):
    HOME.mkdir(exist_ok=True)
    if mode == "wallet":
        if not (HOME / "key").exists():
            (HOME / "key").write_text("0x" + secrets.token_hex(32))
        print(address(), int(Wallet(PUBLIC, HOME / "sepolia.json").rpc("eth_getBalance", address(), "latest"), 16) / 1e18, "Sepolia ETH")
    elif mode == "rehearse":
        log = HOME / "rehearsal.json"
        log.unlink(missing_ok=True)
        port = 8671
        node = subprocess.Popen([str(TOOLS / "foundry/anvil.exe"), "--port", str(port), "--hardfork", "amsterdam", "--fork-url", PUBLIC, "--silent"])
        try:
            time.sleep(8)
            w = Wallet(f"http://127.0.0.1:{port}", log)
            w.rpc("anvil_setBalance", w.me, hex(10**18))
            run(w)
            total = sum(int(d["receipt"]["gasUsed"], 16) for d in w.done.values())
            print(len(w.done), "transactions,", total, "gas,", total * TIP / 1e18, "ETH plus base fee")
        finally:
            node.kill()
    elif mode == "send":
        expected = {k: int(d["receipt"]["gasUsed"], 16) for k, d in json.loads((HOME / "rehearsal.json").read_text()).items()}
        w = Wallet(PUBLIC, HOME / "sepolia.json", expected)
        run(w)
        write("testnet.csv", [{"transaction": k, "hash": d["hash"], "block": int(d["receipt"]["blockNumber"], 16), "contract": d["receipt"]["contractAddress"] or "",
                               "gas_used": int(d["receipt"]["gasUsed"], 16), "gas_rehearsed": expected[k]} for k, d in w.done.items()])


if __name__ == "__main__":
    main(sys.argv[1])
