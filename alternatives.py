"""Falcon, LMS, ML-DSA-44 and ML-DSA-87 committees in the same bridge as measure.py. Usage: python alternatives.py

Rules: Osaka with and without the transaction cap, then Anvil's Amsterdam rules.
LMS keys have height 20, as ERC-8443 recommends. Building 2^20 leaves in Python is too slow, so
each key is one real leaf under a random authentication path: it verifies like any other key.
"""
import hashlib
import importlib.util
import json
import random
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor

from falcon_signer import Q, REPO, FalconSigner, standard
from measure import CAP, N, OUT, TOOLS, Chain, abi, artifact, calldata_cost, code_contract, committee, keccak, word, write
from mldsa65 import Signer, expand

_spec = importlib.util.spec_from_file_location("lms_ref", TOOLS / "src/lms/py/lms_ref.py")
lms = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lms)

ROOTS = [hashlib.sha256(b"root-%d" % i).digest() for i in range(2)]
FALCON = {"Falcon-512": (512, "ZKNOX_falcon8"), "Falcon-1024": (1024, "ZKNOX_falcon1024")}
LMS = {"LMS W4 h20": 3, "LMS W2 h20": 2}
MLDSA = {"ML-DSA-44": ("ZKNOX_dilithium", 1), "ML-DSA-87": ("ZKNOX_dilithium87", 3)}     # verifier, code contracts per key
SCHEMES = [*FALCON, *LMS, *MLDSA]
STANDARD = {"ML-DSA-44": 6500, "ML-DSA-87": 13500, "Falcon-512": 3000}      # draft precompile prices: EIP-8355, EIP-8052


class LmsSigner:
    HEIGHT_20 = 8

    def __init__(self, ots, i):
        rng = random.Random(f"qlink-lms-{ots}-{i}")
        self.ots, self.I, self.q = ots, rng.randbytes(16), rng.randrange(1 << 20)
        self.x, leaf = lms.lmots_keygen(ots, self.I, self.q, rng.randbytes(32))
        self.path = [rng.randbytes(32) for _ in range(20)]
        self.key = lms.u32str(self.HEIGHT_20) + lms.u32str(ots) + self.I + lms.lms_root_from(self.I, self.q, 20, 32, leaf, self.path)

    def sign(self, message):
        ots = lms.lmots_sign(self.ots, self.I, self.q, self.x, message, C=hashlib.sha256(self.I + message).digest())
        sig = lms.u32str(self.q) + ots + lms.u32str(self.HEIGHT_20) + b"".join(self.path)
        assert lms.lms_verify(message, sig, self.key)
        return sig


class MlDsaSigner(Signer):
    def __init__(self, name, i):
        self.folder = tempfile.TemporaryDirectory()
        super().__init__(hashlib.sha256(b"qlink-bench-%d" % i).digest(), self.folder.name, name)
        self.key = expand(self.pk)


def make(scheme, i):
    if scheme in Signer.SIZES:
        return MlDsaSigner(scheme, i)
    if scheme in FALCON:
        return FalconSigner(FALCON[scheme][0], hashlib.sha256(b"qlink-falcon-%d" % i).digest())
    return LmsSigner(LMS[scheme], i)


def encode_key(h):
    """The standard 897-byte Falcon-512 key: header and 14-bit coefficients."""
    return b"\x09" + sum(x << (14 * (511 - i)) for i, x in enumerate(h)).to_bytes(896, "big")


def key_of(job):
    s = make(*job)
    pk = s.pk if job[0] in Signer.SIZES else encode_key(s.h) if job[0] == "Falcon-512" else b""
    return s.key, pk


def sign(job):
    scheme, i, messages = job
    s = make(scheme, i)
    return [s.sign(m) for m in messages]


def bytes_array(items):
    """abi.encode(bytes[])"""
    body, heads = b"", b""
    for x in items:
        heads += word(32 * len(items) + len(body))
        body += word(len(x)) + x + bytes(-len(x) % 32)
    return word(32) + word(len(items)) + heads + body


def falcon_committee(listed):
    """abi.encode(bytes32[] packed-key hashes, address[] code)"""
    return abi(("w", [h for h, _ in listed]), ("w", [word(a) for _, a in listed]))


class Alternatives:
    def __init__(self, chain, keys):
        self.c, self.bridge, self.enc, self.setup, self.verifier = chain, {}, {}, [], {}
        out = TOOLS / "build/out"
        helper = bytes.fromhex((TOOLS / "src/falcon8/test/f1600_zknox.hex").read_text().strip().replace("0x", ""))
        _, h = chain.must(None, b"\x61" + len(helper).to_bytes(2, "big") + bytes.fromhex("80600a5f395ff3") + helper)
        _, zh = chain.must(None, bytes.fromhex((TOOLS / "src/zknox/test/f1600_65_init.hex").read_text().strip().replace("0x", "")))
        for s in SCHEMES:
            stored = 0
            if s in FALCON:
                n, name = FALCON[s]
                code, _ = artifact(TOOLS / "src/falcon8/out", name + ".sol", name)
                _, v = chain.must(None, code + abi(h))
                made = [chain.must(None, code_contract(k)) for k in keys[s]]
                stored = sum(g for g, _ in made)
                listed = [(keccak(k), a) for k, (_, a) in zip(keys[s], made)]
                self.enc[s] = [falcon_committee(listed), falcon_committee(listed[::-1])]
                code, sel = artifact(out, "Falcon.sol", "FalconBridge")
                tail = (v, 2 * n)
                self.verifier[s] = v
            elif s in MLDSA:
                name, parts = MLDSA[s]
                code, _ = artifact(TOOLS / "src/zknox/out", name + ".sol", name)
                _, v = chain.must(None, code + abi(zh))
                size, made = len(keys[s][0]) // parts, []
                for k in keys[s]:
                    pieces = [chain.must(None, code_contract(k[j * size : j * size + size])) for j in range(parts)]
                    stored += sum(g for g, _ in pieces)
                    made.append([a for _, a in pieces])
                self.enc[s] = [committee([a for m in order for a in m]) for order in (made, made[::-1])]
                code, sel = artifact(out, "MlDsa.sol", "MlDsaBridge")
                tail = (v, parts * size, Signer.SIZES[s][1], parts)
            else:
                self.enc[s] = [bytes_array(keys[s]), bytes_array(keys[s][::-1])]
                code, sel = artifact(out, "Lms.sol", "LmsBridge")
                tail = (12 + 32 * (lms.LMOTS[LMS[s]][2] + 1) + 640,)
            deploy, self.bridge[s] = chain.must(None, code + abi(1, ("b", self.enc[s][0]), *tail))
            self.setup.append({"scheme": s, "stored_key_bytes": len(keys[s][0]), "key_storage_31": stored, "bridge_deployment": deploy})
            self.sel = {**getattr(self, "sel", {}), **sel}

    def run(self, scheme, threshold, data, keep=False):
        b = self.bridge[scheme]
        snap = self.c.rpc("evm_snapshot")
        self.c.rpc("anvil_setStorageAt", b, hex(0), "0x" + word(threshold).hex())
        try:
            ok, gas, _ = self.c.send(b, data)
        except RuntimeError:
            ok, gas = False, None
        if not keep:
            self.c.rpc("evm_revert", snap)
        return ok, gas


def gas_at(rows, scheme, k=21):
    return next(r["gas_used"] for r in rows if r["mode"] == scheme and r["k"] == k)


def main():
    jobs = [(s, i) for s in SCHEMES for i in range(N)]
    with ProcessPoolExecutor(6) as pool:
        both = list(pool.map(key_of, jobs))
        flat, standard_keys = [k for k, _ in both], {s: [p for _, p in both[j * N : j * N + N]] for j, s in enumerate(SCHEMES)}
        keys = {s: flat[j * N : j * N + N] for j, s in enumerate(SCHEMES)}
        chains = {"osaka": Chain(8661, False), "capped": Chain(8662, True), "amsterdam": Chain(8663, False, "amsterdam")}
        try:
            at = {name: Alternatives(c, keys) for name, c in chains.items()}
            A, B, C = at["osaka"], at["capped"], at["amsterdam"]
            assert A.bridge == B.bridge == C.bridge
            sel, free = A.sel, A.c
            rotation = {s: free.call(A.bridge[s], sel["rotationRoot(bytes,uint256)"] + abi(("b", A.enc[s][1]), 21)) for s in SCHEMES}
            roots = {s: [*ROOTS, rotation[s]] for s in SCHEMES}
            digests = {s: [free.call(A.bridge[s], sel["digest(bytes32)"] + r) for r in roots[s]] for s in SCHEMES}
            signed = list(pool.map(sign, [(s, i, digests[s]) for s, i in jobs]))
            sigs = {(s, r): [x[r] for x in signed[j * N : j * N + N]] for j, s in enumerate(SCHEMES) for r in range(3)}

            def submit(s, ids, sg=None, root=0, fn="submit"):
                return sel[fn + "(bytes32,bytes,bytes)"] + abi(roots[s][root], ("b", bytes(ids)), ("b", b"".join(sg or [sigs[s, root][i] for i in ids])))

            rows, summary = [], []
            for s in SCHEMES:
                for k in range(1, N + 1):
                    data = submit(s, range(k))
                    ok, gas = A.run(s, k, data)
                    assert ok, (s, k)
                    fits, capped = B.run(s, k, data)
                    assert fits == (gas <= CAP) and (not fits or gas == capped)
                    std, floor = calldata_cost(data)
                    rows.append({"mode": s, "k": k, "gas_used": gas, "calldata_bytes": len(data), "calldata_gas": std,
                                 "floor_gas": floor, "floor_binds": gas == floor, "accepted_under_cap": fits})
                ok, next_gas = C.run(s, 21, submit(s, range(21)))
                # Anvil applies the 2^24 execution cap under Amsterdam, so a quorum above it fails there too
                assert ok or gas_at(rows, s) > CAP
                next_gas = next_gas if ok else ""
                rotate = sel["rotate(bytes,uint256)"] + abi(("b", A.enc[s][1]), 21)
                snap = free.rpc("evm_snapshot")
                assert free.reverts(A.bridge[s], rotate, keccak(b"NotApproved()")[:4])
                approve = A.run(s, 21, submit(s, range(21), root=2), keep=True)
                install, _ = free.must(A.bridge[s], rotate)
                assert approve[0]
                free.rpc("evm_revert", snap)
                install_amsterdam = ""
                if ok:
                    snap = C.c.rpc("evm_snapshot")
                    assert C.run(s, 21, submit(s, range(21), root=2), keep=True)[0]
                    install_amsterdam, _ = C.c.must(C.bridge[s], rotate)
                    C.c.rpc("evm_revert", snap)
                gas = gas_at(rows, s)
                setup = {x["scheme"]: x for x in A.setup}[s]
                summary.append({**setup, "key_storage_31_amsterdam": {x["scheme"]: x for x in C.setup}[s]["key_storage_31"],
                                "signature_bytes": len(sigs[s, 0][0]), "gas_k21": gas, "gas_k21_amsterdam": next_gas,
                                "largest_k_under_cap": max(r["k"] for r in rows if r["mode"] == s and r["accepted_under_cap"]),
                                "rotation_approve": approve[1], "rotation_install": install, "rotation_install_amsterdam": install_amsterdam})
                print(summary[-1])
            write("alternatives_quorum.csv", rows)
            write("alternatives.csv", summary)

            priced = []
            for s, price in STANDARD.items():
                small = [standard(x, 512) for x in sigs[s, 0]] if s in FALCON else sigs[s, 0]
                row = {"scheme": s, "draft_price": price, "key_bytes": len(standard_keys[s][0]), "signature_bytes": len(small[0])}
                for rules, b in (("osaka", A), ("amsterdam", C)):
                    snap = b.c.rpc("evm_snapshot")
                    made = [b.c.must(None, code_contract(k)) for k in standard_keys[s]]
                    code, _ = artifact(TOOLS / "build/out", "Bridge.sol", "PriceStandIn")
                    _, target = b.c.must(None, code + abi(price))
                    code, _ = artifact(TOOLS / "build/out", "MlDsa.sol", "PricedBridge")
                    _, bridge = b.c.must(None, code + abi(21, ("b", committee([a for _, a in made])), target, len(standard_keys[s][0]), len(small[0])))
                    row[f"gas_k21_{rules}"], _ = b.c.must(bridge, submit(s, range(21), small[:21]))
                    row[f"store_31_keys_{rules}"] = sum(g for g, _ in made)
                    b.c.rpc("evm_revert", snap)
                priced.append(row)
                print(row)
            write("precompile_prices.csv", priced)

            official = {}
            check = keccak(b"verify(bytes,bytes,uint256[],uint256[])")[:4]
            for s, (n, _) in FALCON.items():
                kat = json.load(open(REPO / f"test/falcon{n}_vectors.json"))["kat"]
                raw = lambda x: bytes.fromhex(x[2:])
                asks = lambda v, m: free.call(A.verifier[s], check + abi(("b", m), ("b", raw(v["salt"])), *[("w", [raw(w) for w in v[f]]) for f in ("s2", "ntth")]))
                official[s] = {"official_signatures": len(kat), "accepted": sum(asks(v, raw(v["msg"])) == word(1) for v in kat),
                               "accepted_with_a_changed_message": sum(asks(v, raw(v["msg"]) + b"x") == word(1) for v in kat)}
            json.dump(official, open(OUT / "falcon_official.json", "w"), indent=1)
            print(official)
            assert all(x["accepted"] == x["official_signatures"] and x["accepted_with_a_changed_message"] == 0 for x in official.values())

            err = lambda e: keccak(e.encode())[:4]
            tests = []

            def expect(s, case, data, error):
                tests.append({"scheme": s, "case": case, "expected": error, "passed": free.reverts(A.bridge[s], data, err(error))})

            for s in SCHEMES:
                free.rpc("anvil_setStorageAt", A.bridge[s], hex(0), "0x" + word(3).hex())
                sg, other = sigs[s, 0], sigs[SCHEMES[SCHEMES.index(s) ^ 1], 0]
                flips = {place: bytes(b ^ (j == at_) for j, b in enumerate(sg[2])) for place, at_ in (("start", 9), ("middle", 700), ("end", len(sg[2]) - 1))}
                bad = "BadSignature()"
                expect(s, "same signer twice", submit(s, [0, 1, 1]), "BadSigner()")
                expect(s, "signers out of order", submit(s, [1, 0, 2]), "BadSigner()")
                expect(s, "index outside the committee", submit(s, [0, 1, 31], sg[:3]), "BadSigner()")
                expect(s, "signature of another signer", submit(s, [0, 1, 2], [sg[0], sg[1], sg[3]]), bad)
                for place, x in flips.items():
                    expect(s, f"one flipped bit, {place}", submit(s, [0, 1, 2], [sg[0], sg[1], x]), bad)
                expect(s, "signatures for another root", submit(s, [0, 1, 2], sg[:3], root=1), bad)
                expect(s, "one signature short", submit(s, [0, 1]), "BelowThreshold()")
                expect(s, "truncated signature", submit(s, [0, 1, 2], [sg[0], sg[1], sg[2][:-1]]), "BadLength()")
                expect(s, "signatures of the sister scheme", submit(s, [0, 1, 2], other[:3]), "BadLength()")
                free.rpc("anvil_setChainId", 1)
                expect(s, "replay on another chain id", submit(s, [0, 1, 2]), bad)
                free.rpc("anvil_setChainId", 31337)
                if s in FALCON:
                    words = [int.from_bytes(sg[2][j : j + 32], "big") for j in range(40, len(sg[2]), 32)]
                    lift = [w + Q if j == 0 else w for j, w in enumerate(words)]
                    expect(s, "same s2 with a coefficient plus q", submit(s, [0, 1, 2], [sg[0], sg[1], sg[2][:40] + b"".join(map(word, lift))]), bad)
                    expect(s, "all-zero s2", submit(s, [0, 1, 2], [sg[0], sg[1], sg[2][:40] + bytes(len(sg[2]) - 40)]), bad)
                    for case, field in (("key field equal to q", Q), ("key field of 2^15", 1 << 15)):
                        _, a = free.must(None, code_contract(keys[s][0][:-2] + field.to_bytes(2, "big")))
                        code, _ = artifact(TOOLS / "build/out", "Falcon.sol", "FalconBridge")
                        bad_key = keys[s][0][:-2] + field.to_bytes(2, "big")
                        deploy = code + abi(1, ("b", falcon_committee([(keccak(bad_key), a)])), 1, len(bad_key))
                        tests.append({"scheme": s, "case": case, "expected": "BadKey()", "passed": free.reverts(None, deploy, err("BadKey()"))})
                    _, a = free.must(None, code_contract(keys[s][1]))
                    deploy = code + abi(1, ("b", falcon_committee([(keccak(keys[s][0]), a)])), 1, len(keys[s][0]))
                    tests.append({"scheme": s, "case": "stored key that is not the approved one", "expected": "BadKey()", "passed": free.reverts(None, deploy, err("BadKey()"))})
                    runnable = code_contract(keys[s][0])
                    runnable = runnable[: runnable.index(b"\0" + keys[s][0])] + b"\x5b" + keys[s][0]
                    _, a = free.must(None, runnable)
                    deploy = code + abi(1, ("b", falcon_committee([(keccak(keys[s][0]), a)])), 1, len(keys[s][0]))
                    tests.append({"scheme": s, "case": "approved key behind code that can run", "expected": "BadKey()", "passed": free.reverts(None, deploy, err("BadKey()"))})
                snap = free.rpc("evm_snapshot")
                free.must(A.bridge[s], submit(s, [0, 1, 2]))
                expect(s, "accepted root submitted again", submit(s, [0, 1, 2]), "Replay()")
                if s in LMS:
                    expect(s, "one-time leaf used for a second root", submit(s, [0, 1, 2], root=1), "LeafReused()")
                free.rpc("evm_revert", snap)
                snap = free.rpc("evm_snapshot")
                for _ in range(2):
                    free.must(A.bridge[s], submit(s, [0, 1], fn="contribute"))
                tests.append({"scheme": s, "case": "split quorum padded with repeats", "expected": "root stays unaccepted",
                              "passed": int.from_bytes(free.call(A.bridge[s], sel["accepted(bytes32)"] + ROOTS[0]), "big") == 0})
                free.rpc("evm_revert", snap)
            write("alternatives_negative_tests.csv", tests)
            failed = [t for t in tests if not t["passed"]]
            print(f"{len(tests) - len(failed)} of {len(tests)} negative tests passed")
            assert not failed, failed
        finally:
            for c in chains.values():
                c.proc.kill()


if __name__ == "__main__":
    sys.exit(main())
