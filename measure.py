"""Measures k-of-n bridge attestations in real transactions on a local Anvil chain.

Usage: python measure.py   (paths to the pinned tools are in README.md)
"""
import csv
import hashlib
import http.client
import json
import random
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from mldsa65 import Signer, expand

TOOLS = Path(__file__).resolve().parent / "tools"   # tools/src: verifiers from vendor/; tools/build: outputs
CAP = 1 << 24                    # EIP-7825
N = 31
SENDER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"  # Anvil's public test account
OUT = Path(__file__).parent / "results"


def artifact(root, file, name):
    d = json.load(open(root / file / f"{name}.json"))
    return bytes.fromhex(d["bytecode"]["object"][2:]), {k: bytes.fromhex(v) for k, v in d["methodIdentifiers"].items()}


class Chain:
    def __init__(self, port, capped, fork="osaka"):
        self.http = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        args = [TOOLS / "foundry/anvil.exe", "--port", port, "--hardfork", fork, "--silent", "--gas-limit", 4 * 10**9]
        if capped:
            args.append("--enable-tx-gas-limit")
        self.limit = CAP if capped else 10**9
        self.proc = subprocess.Popen(list(map(str, args)))
        for _ in range(100):
            try:
                self.rpc("eth_chainId")
                return
            except OSError:
                self.http.close()
                time.sleep(0.1)
        raise RuntimeError("anvil did not start")

    def rpc(self, method, *params):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        self.http.request("POST", "/", body, {"content-type": "application/json"})
        r = json.loads(self.http.getresponse().read())
        if "error" in r:
            raise RuntimeError(json.dumps(r["error"])[:300])
        return r["result"]

    def send(self, to, data, limit=None, value=0):
        tx = {"from": SENDER, "data": "0x" + data.hex(), "gas": hex(limit or self.limit), "gasPrice": hex(2 * 10**9), "value": hex(value)}
        if to:
            tx["to"] = to
        tx_hash = self.rpc("eth_sendTransaction", tx)
        for _ in range(1000):
            r = self.rpc("eth_getTransactionReceipt", tx_hash)
            if r:
                break
            time.sleep(0.01)
        return int(r["status"], 16) == 1, int(r["gasUsed"], 16), r["contractAddress"]

    def must(self, to, data):
        ok, gas, addr = self.send(to, data)
        assert ok, "transaction reverted"
        return gas, addr

    def call(self, to, data):
        return bytes.fromhex(self.rpc("eth_call", {"from": SENDER, "to": to, "data": "0x" + data.hex(), "gas": hex(10**9)}, "latest")[2:])

    def reverts(self, to, data, error):
        try:
            self.call(to, data)
        except RuntimeError as e:
            return error.hex() in str(e)
        return False


def word(x):
    return x.to_bytes(32, "big") if isinstance(x, int) else bytes(12) + bytes.fromhex(x[2:])


def abi(*args):
    """int / address / bytes32 are static, ('b', data) is bytes, ('w', words) a word array."""
    head, tail = b"", b""
    for a in args:
        if isinstance(a, tuple):
            head += word(32 * len(args) + len(tail))
            tail += word(len(a[1])) + (a[1] + bytes(-len(a[1]) % 32) if a[0] == "b" else b"".join(a[1]))
        else:
            head += a if isinstance(a, bytes) else word(a)
    return head + tail


def cast(*args):
    return subprocess.run([str(TOOLS / "foundry/cast.exe"), *args], check=True, capture_output=True, text=True).stdout.strip()


def keccak(data):
    return bytes.fromhex(cast("keccak", "0x" + data.hex())[2:])


def code_contract(data):
    code = b"\0" + data
    return b"\x63" + len(code).to_bytes(4, "big") + bytes.fromhex("80600e6000396000f3") + code


def calldata_cost(data):
    tokens = data.count(0) + 4 * (len(data) - data.count(0))
    return 4 * tokens, 21000 + 10 * tokens      # standard charge, EIP-7623 floor


def committee(items):
    """abi.encode of address[], bytes32[] or, for pairs, address[2][]."""
    return abi(("w", [word(x) if isinstance(x, str) else x for x in items]))


def pairs(items):
    return word(32) + word(len(items)) + b"".join(word(x) for pair in items for x in pair)


def forge(m, tr=bytes(64)):
    """A signature made without any secret, valid for every key with t1 = 0 (by default the all-zero expanded key)."""
    mu = hashlib.shake_256(tr + b"\0\0" + m).digest(64)
    c = hashlib.shake_256(mu + bytes(768)).digest(48)       # z = 0 and t1 = 0 give w1 = 0
    z = sum((1 << 19) << (20 * i) for i in range(256)).to_bytes(640, "little") * 5   # z = 0
    return c + z + bytes(61)


NULL_KEY = (word(32) + bytes(1024)) * 36 + word(64) + bytes(64)


class Bench:
    """Identical deployment on every chain, so addresses and signatures carry over."""

    def __init__(self, chain, signers, ecdsa):
        self.c, self.setup = chain, {}
        zk, sk, own = TOOLS / "src/zknox/out", TOOLS / "src/skale/out", TOOLS / "build/out"
        helper = bytes.fromhex((TOOLS / "src/zknox/test/f1600_65_init.hex").read_text().strip().replace("0x", ""))
        self.setup["ZKNOX Keccak helper, once per chain"], h = chain.must(None, helper)
        code, _ = artifact(zk, "ZKNOX_dilithium65.sol", "ZKNOX_dilithium65")
        self.setup["ZKNOX verifier, once per chain"], v = chain.must(None, code + abi(h))

        code, self.zsel = artifact(own, "Bridge.sol", "ZknoxBridge")
        self.zcode, self.zverifier = code, v
        self.pairs, spent = [], []
        for s in signers:
            g1, a = chain.must(None, code_contract(s.blob[:19056]))
            g2, b = chain.must(None, code_contract(s.blob[19056:]))
            self.pairs.append((a, b))
            spent.append(g1 + g2)
        self.setup["ZKNOX expanded keys, 31 signers"] = sum(spent)
        self.setup["ZKNOX expanded key, mean per signer"] = sum(spent) // N
        self.setup["ZknoxBridge deployment with 31 signers"], self.zknox = chain.must(None, code + abi(1, ("b", pairs(self.pairs)), v, 0))

        code, fsel = artifact(sk, "MLDSAKeyFactory.sol", "MLDSAKeyFactory")
        self.setup["SKALE factory, once per chain"], f = chain.must(None, code)
        spent = []
        for s in signers[:8]:
            spent += [chain.must(f, fsel[fn + "(uint8,bytes)"] + abi(1, ("b", s.pk)))[0] for fn in ("registerA", "registerT")]
        self.setup["SKALE expanded key, mean per signer (8 registered)"] = sum(spent) // 8
        self.hashes = [s.pk_hash for s in signers]
        code, _ = artifact(own, "Bridge.sol", "SkaleBridge")
        self.setup["SkaleBridge deployment with 31 signers"], self.skale = chain.must(None, code + abi(1, ("b", committee(self.hashes)), f))

        self.owners = [a for _, a in ecdsa]
        code, _ = artifact(own, "Bridge.sol", "EcdsaBridge")
        self.setup["EcdsaBridge deployment with 31 signers"], self.ecdsa = chain.must(None, code + abi(1, ("b", committee(self.owners))))

        self.priced = {}
        raw_keys = [chain.must(None, code_contract(s.pk)) for s in signers]
        self.setup["FIPS 204 key as code, mean per signer"] = sum(g for g, _ in raw_keys) // N
        for price in (9000, 17000):
            code, _ = artifact(own, "Bridge.sol", "PriceStandIn")
            _, target = chain.must(None, code + abi(price))
            code, _ = artifact(own, "Bridge.sol", "PrecompilePriceBridge")
            _, self.priced[price] = chain.must(None, code + abi(1, ("b", committee([a for _, a in raw_keys])), target))

    def digest(self, bridge, root):
        return self.c.call(bridge, self.zsel["digest(bytes32)"] + root)

    def isolated(self, bridge, threshold, data):
        """Runs one transaction with the given threshold, then rolls the chain back."""
        snap = self.c.rpc("evm_snapshot")
        self.c.rpc("anvil_setStorageAt", bridge, hex(0), "0x" + word(threshold).hex())
        try:
            ok, gas, _ = self.c.send(bridge, data)
        except RuntimeError:
            ok, gas = False, None
        self.c.rpc("evm_revert", snap)
        return ok, gas


def write(name, rows):
    OUT.mkdir(exist_ok=True)
    with open(OUT / name, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, rows[0].keys())
        w.writeheader()
        w.writerows(rows)


def main():
    t0 = time.time()
    rng = random.Random(7)
    pool = ThreadPoolExecutor(6)
    with tempfile.TemporaryDirectory() as tmp:
        signers = list(pool.map(lambda i: Signer(hashlib.sha256(b"qlink-bench-%d" % i).digest(), tmp), range(N)))
        for s in signers:
            s.blob = expand(s.pk)
        for s, h in zip(signers, pool.map(lambda s: keccak(s.pk), signers)):
            s.pk_hash = h
        keys = ["0x" + hashlib.sha256(b"qlink-ecdsa-%d" % i).hexdigest() for i in range(N)]
        ecdsa = list(zip(keys, pool.map(lambda k: cast("wallet", "address", "--private-key", k), keys)))

        free, capped = Chain(8651, False), Chain(8652, True)
        try:
            # the blob is too long for a command line, so let the chain hash it (SHA3 over calldata)
            hasher = bytes.fromhex("600d600a5f39600d5ff3" + "365f5f37365f205f5260205ff3")
            snap = free.rpc("evm_snapshot")
            _, hx = free.must(None, hasher)
            for s in signers:
                s.blob_hash = free.call(hx, s.blob)
            assert free.call(hx, signers[0].pk) == signers[0].pk_hash
            free.rpc("evm_revert", snap)

            A, B = Bench(free, signers, ecdsa), Bench(capped, signers, ecdsa)
            assert (A.zknox, A.skale, A.ecdsa) == (B.zknox, B.skale, B.ecdsa)
            write("setup.csv", [{"item": k, "gas": v} for k, v in A.setup.items()])

            roots = [hashlib.sha256(b"root-%d" % i).digest() for i in range(5)]
            sel = A.zsel

            def sigs(bridge, root):
                m = A.digest(bridge, root)
                if bridge == A.ecdsa:
                    return list(pool.map(lambda k: bytes.fromhex(cast("wallet", "sign", "--no-hash", "--private-key", k[0], "0x" + m.hex())[2:]), ecdsa))
                return list(pool.map(lambda s: s.sign(m), signers))

            signed = {(b, r): sigs(b, r) for b in (A.zknox, A.skale, A.ecdsa) for r in (roots if b == A.zknox else roots[:1])}
            for b in A.priced.values():
                signed[b, roots[0]] = signed[A.zknox, roots[0]]     # only length and byte content matter here

            def submit(bridge, ids, root=roots[0], fn="submit", keys=False):
                parts = [root, ("b", bytes(ids)), ("b", b"".join(signed[bridge, root][i] for i in ids))]
                name = fn + "(bytes32,bytes,bytes" + (",bytes)" if keys else ")")
                if keys:
                    parts.append(("b", b"".join(signers[i].blob for i in ids)))
                return sel[name] + abi(*parts)

            modes = [
                ("ECDSA", A.ecdsa, range(1, N + 1), {}),
                ("ML-DSA-65 ZKNOX, keys as code", A.zknox, range(1, N + 1), {}),
                ("ML-DSA-65 ZKNOX, keys in calldata", A.zknox, range(1, 15), {"fn": "submitWithKeys", "keys": True}),
                ("ML-DSA-65 SKALE, keys as code", A.skale, range(1, 9), {}),
                ("ML-DSA-65 priced at 9,000 gas (EIP-8355 draft)", A.priced[9000], range(1, N + 1), {}),
                ("ML-DSA-65 priced at 17,000 gas (EIP-8051 draft)", A.priced[17000], range(1, N + 1), {}),
            ]
            rows = []
            for name, bridge, ks, kw in modes:
                for k in ks:
                    data = submit(bridge, list(range(k)), **kw)
                    ok, gas = A.isolated(bridge, k, data)
                    assert ok, (name, k)
                    fits, capped_gas = B.isolated(bridge, k, data)
                    assert not fits or capped_gas == gas
                    std, floor = calldata_cost(data)
                    rows.append({"mode": name, "k": k, "gas_used": gas, "calldata_bytes": len(data), "calldata_gas": std,
                                 "floor_gas": floor, "floor_binds": gas == floor, "accepted_under_cap": fits})
                best = max((r["k"] for r in rows if r["mode"] == name and r["accepted_under_cap"]), default=0)
                print(f"{name}: max k under cap = {best} of {max(ks)} tried")
            write("quorum.csv", rows)

            spread = []
            for k, root in [(k, x) for k in (21, 26) for x in roots for _ in range(4)]:
                    ids = sorted(rng.sample(range(N), k))
                    ok, gas = B.isolated(A.zknox, k, submit(A.zknox, ids, root))
                    spread.append({"k": k, "root": root.hex()[:8], "signers": " ".join(map(str, ids)), "ok_under_cap": ok, "gas_used": gas})
            write("spread.csv", spread)

            split = []
            for name, bridge, total, chunk in [("ZKNOX, keys as code", A.zknox, 21, 11), ("ZKNOX, keys as code", A.zknox, 21, 7),
                                               ("SKALE, keys as code", A.skale, 8, 4), ("SKALE, keys as code", A.skale, 8, 2)]:
                snap = capped.rpc("evm_snapshot")
                capped.rpc("anvil_setStorageAt", bridge, hex(0), "0x" + word(total).hex())
                gas = [capped.must(bridge, submit(bridge, list(range(i, min(i + chunk, total))), fn="contribute"))[0] for i in range(0, total, chunk)]
                assert int.from_bytes(capped.call(bridge, sel["accepted(bytes32)"] + roots[0]), "big") == 1
                capped.rpc("evm_revert", snap)
                split.append({"mode": name, "quorum": total, "txs": len(gas), "total_gas": sum(gas), "largest_tx": max(gas)})
            write("split.csv", split)

            err = lambda e: keccak(e.encode())[:4]
            is_accepted = lambda c, b, root: int.from_bytes(c.call(b, sel["accepted(bytes32)"] + root), "big") == 1
            threshold = lambda c, b, t: c.rpc("anvil_setStorageAt", b, hex(0), "0x" + word(t).hex())
            raw = lambda ids, sg, root=roots[0]: sel["submit(bytes32,bytes,bytes)"] + abi(root, ("b", bytes(ids)), ("b", b"".join(sg)))
            committees = {A.zknox: pairs(A.pairs[::-1]), A.skale: committee(A.hashes[::-1]), A.ecdsa: committee(A.owners[::-1])}
            names = {A.zknox: "ZKNOX", A.skale: "SKALE", A.ecdsa: "ECDSA"}
            rotate = lambda enc, t: sel["rotate(bytes,uint256)"] + abi(("b", enc), t)

            # rotation of all 31 seats, on the chain that enforces the cap
            rotation = []
            for b in (A.zknox, A.ecdsa):
                snap = capped.rpc("evm_snapshot")
                threshold(capped, b, 21)
                root = capped.call(b, sel["rotationRoot(bytes,uint256)"] + abi(("b", committees[b]), 21))
                approve, _ = capped.must(b, raw(range(21), sigs(b, root)[:21], root))
                install, _ = capped.must(b, rotate(committees[b], 21))
                assert int.from_bytes(capped.call(b, sel["epoch()"]), "big") == 1
                rotation.append({"bridge": names[b], "approve_gas": approve, "install_gas": install,
                                 "new_key_storage_gas": A.setup["ZKNOX expanded keys, 31 signers"] if b == A.zknox else 0})
                capped.rpc("evm_revert", snap)
            write("rotation.csv", rotation)

            # negative tests on every bridge, 3-of-31
            tests = []
            def expect(b, case, data, error):
                tests.append({"bridge": names.get(b, "ZKNOX"), "case": case, "expected": error, "passed": free.reverts(b, data, err(error))})

            for b in names:
                threshold(free, b, 3)
                sg = signed[b, roots[0]]
                flip = bytearray(sg[2]); flip[40] ^= 1
                other = signed[A.zknox if b != A.zknox else A.skale, roots[0]]
                expect(b, "same signer twice", raw([0, 1, 1], [sg[0], sg[1], sg[1]]), "BadSigner()")
                expect(b, "signers out of order", raw([1, 0, 2], [sg[1], sg[0], sg[2]]), "BadSigner()")
                expect(b, "index outside the committee", raw([0, 1, 31], sg[:3]), "BadSigner()")
                expect(b, "signature of another signer", raw([0, 1, 2], [sg[0], sg[1], sg[3]]), "BadSignature()")
                expect(b, "one flipped signature bit", raw([0, 1, 2], [sg[0], sg[1], bytes(flip)]), "BadSignature()")
                expect(b, "signatures for another root", raw([0, 1, 2], sg[:3], roots[1]), "BadSignature()")
                expect(b, "one signature short", raw([0, 1], sg[:2]), "BelowThreshold()")
                expect(b, "truncated signature", raw([0, 1, 2], [sg[0], sg[1], sg[2][:-1]]), "BadLength()")
                expect(b, "rotation nobody approved", rotate(committees[b], 21), "NotApproved()")
                if b != A.ecdsa:
                    expect(b, "signatures made for another bridge", raw([0, 1, 2], other[:3]), "BadSignature()")
                    bad_z = sg[2][:48] + bytes(640) + sg[2][688:]                # z coefficients at gamma1
                    bad_h = sg[2][:3303] + b"\xff" * 6                          # hint counters past omega
                    expect(b, "z out of range", raw([0, 1, 2], [sg[0], sg[1], bad_z]), "BadSignature()")
                    expect(b, "malformed hint", raw([0, 1, 2], [sg[0], sg[1], bad_h]), "BadSignature()")
                free.rpc("anvil_setChainId", 1)
                expect(b, "replay on another chain id", raw([0, 1, 2], sg[:3]), "BadSignature()")
                free.rpc("anvil_setChainId", 31337)

                snap = free.rpc("evm_snapshot")
                free.must(b, raw([0, 1, 2], sg[:3]))
                expect(b, "accepted root submitted again", raw([0, 1, 2], sg[:3]), "Replay()")
                free.rpc("evm_revert", snap)
                snap = free.rpc("evm_snapshot")
                for _ in range(2):
                    free.must(b, sel["contribute(bytes32,bytes,bytes)"] + abi(roots[0], ("b", bytes([0, 1])), ("b", b"".join(sg[:2]))))
                tests.append({"bridge": names[b], "case": "split quorum padded with repeats", "expected": "root stays unaccepted", "passed": not is_accepted(free, b, roots[0])})
                free.rpc("evm_revert", snap)
                snap = free.rpc("evm_snapshot")
                root = free.call(b, sel["rotationRoot(bytes,uint256)"] + abi(("b", committees[b]), 3))
                free.must(b, raw([0, 1, 2], sigs(b, root)[:3], root))
                expect(b, "approved rotation with a changed threshold", rotate(committees[b], 1), "NotApproved()")
                free.must(b, rotate(committees[b], 3))
                expect(b, "old committee after rotation", raw([0, 1, 2], sg[:3]), "BadSignature()")
                expect(b, "same rotation twice", rotate(committees[b], 3), "NotApproved()")
                free.rpc("evm_revert", snap)
            z, sg = A.zknox, signed[A.zknox, roots[0]]
            swapped = b"".join(signers[i].blob for i in (0, 1, 3))
            expect(z, "substituted calldata key", sel["submitWithKeys(bytes32,bytes,bytes,bytes)"] + abi(roots[0], ("b", bytes([0, 1, 2])), ("b", b"".join(sg[:3])), ("b", swapped)), "BadSigner()")
            zero = A.zcode + abi(0, ("b", pairs(A.pairs)), A.zverifier, 0)
            tests.append({"bridge": "ZKNOX", "case": "deployment with threshold 0", "expected": "BadThreshold()", "passed": free.send(None, zero)[0] is False})

            # what an unchecked expanded key allows: honest seats 0 and 1, a null key in seat 2
            _, a = free.must(None, code_contract(NULL_KEY[:19056]))
            _, b = free.must(None, code_contract(NULL_KEY[19056:]))
            _, victim = free.must(None, A.zcode + abi(1, ("b", pairs(A.pairs[:2] + [(a, b)])), A.zverifier, 0))
            ok, _, _ = free.send(victim, raw([2], [forge(A.digest(victim, roots[0]))]))
            forged = ok and is_accepted(free, victim, roots[0])
            json.dump({"null_expanded_key_lets_anyone_sign": forged}, open(OUT / "forgery.json", "w"))
            print("signature forged without a secret under a null expanded key:", forged)

            # batches: a root over B messages, then one execution
            batch, _ = [], free.must(None, hasher)
            hx2 = _[1]
            run_sel = sel["execute(bytes32,(uint256,uint256,uint256,address,address,address,uint256),bytes32[])"]
            hash_ = lambda x: free.call(hx2, x)
            for depth in (0, 4, 8, 10):
                make = lambda **kw: [word(kw.get(k, v)) for k, v in dict(src=1, nonce=depth + 1, dst=31337, bridge=z, token="0x" + "11" * 20,
                                                                         to="0x" + f"{depth + 0x22:02x}" * 20, amount=10**18).items()]
                message = make()
                leaf = root = hash_(hash_(b"".join(message)))
                proof = [rng.randbytes(32) for _ in range(depth)]   # siblings; the other leaves are irrelevant to cost
                for p in proof:
                    root = hash_(min(root, p) + max(root, p))
                m = A.digest(z, root)
                run = run_sel + abi(root, *message, ("w", proof))
                if depth == 4:
                    expect(z, "execution under an unaccepted root", run, "BadProof()")
                free.must(z, raw([0, 1, 2], [s.sign(m) for s in signers[:3]], root))
                if depth == 4:
                    expect(z, "changed amount", run_sel + abi(root, *make(amount=10**19), ("w", proof)), "BadProof()")
                    expect(z, "message for another bridge", run_sel + abi(root, *make(bridge=A.ecdsa), ("w", proof)), "WrongDestination()")
                    expect(z, "wrong proof", run_sel + abi(root, *message, ("w", proof[::-1])), "BadProof()")
                gas, _ = free.must(z, run)
                if depth == 4:
                    expect(z, "message executed twice", run, "Replay()")
                batch.append({"messages_in_batch": 1 << depth, "execute_gas": gas})
            write("execute.csv", batch)
            write("negative_tests.csv", tests)
            failed = [t for t in tests if not t["passed"]]

            at = {r["mode"]: r["gas_used"] for r in rows if r["k"] == 21}
            quorums = {"ml_dsa_65": at["ML-DSA-65 ZKNOX, keys as code"], "ecdsa": at["ECDSA"], "precompile_9000": at["ML-DSA-65 priced at 9,000 gas (EIP-8355 draft)"]}
            per = [{"messages_in_batch": b["messages_in_batch"], **{k: round(v / b["messages_in_batch"] + b["execute_gas"]) for k, v in quorums.items()}} for b in batch]
            for x in per:
                x["ml_dsa_65_over_ecdsa"] = round(x["ml_dsa_65"] / x["ecdsa"], 2)
            write("per_message_21_of_31.csv", per)
            json.dump({"anvil": subprocess.run([str(TOOLS / "foundry/anvil.exe"), "--version"], capture_output=True, text=True).stdout.split("\n")[:2],
                       "zknox": "742604e45d4e9a39e958f25e248a9d227130c10e", "skale": "088fee22dcacfc788fbf79bcc1b62daf4f26a5cf"},
                      open(OUT / "versions.json", "w"), indent=1)
            print(f"{len(tests) - len(failed)} of {len(tests)} negative tests passed, {time.time() - t0:.0f}s")
            assert not failed, failed
        finally:
            free.proc.kill()
            capped.proc.kill()


if __name__ == "__main__":
    main()
