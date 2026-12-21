"""The same committee under Anvil's Amsterdam rules. Usage: python next_fork.py"""
import hashlib
import tempfile
from concurrent.futures import ThreadPoolExecutor

from measure import N, TOOLS, Chain, Signer, abi, artifact, cast, code_contract, committee, expand, pairs, word, write


def run(fork, port, signers, wallets, pool):
    chain = Chain(port, False, fork)
    try:
        helper = bytes.fromhex((TOOLS / "src/zknox/test/f1600_65_init.hex").read_text().strip().replace("0x", ""))
        _, h = chain.must(None, helper)
        vcode, _ = artifact(TOOLS / "src/zknox/out", "ZKNOX_dilithium65.sol", "ZKNOX_dilithium65")
        _, verifier = chain.must(None, vcode + abi(h))
        spent, keys = 0, []
        for s in signers:
            (g1, a), (g2, b) = (chain.must(None, code_contract(x)) for x in (s.blob[:19056], s.blob[19056:]))
            spent += g1 + g2
            keys.append((a, b))
        code, sel = artifact(TOOLS / "build/out", "Bridge.sol", "ZknoxBridge")
        ecode, _ = artifact(TOOLS / "build/out", "Bridge.sol", "EcdsaBridge")
        root, out = hashlib.sha256(b"root-0").digest(), {"rules": fork, "expanded_key_storage_per_signer": spent // N}
        def priced():
            raw = [chain.must(None, code_contract(s.pk)) for s in signers]
            out["standard_key_storage_per_signer"] = sum(g for g, _ in raw) // N
            price, _ = artifact(TOOLS / "build/out", "Bridge.sol", "PriceStandIn")
            _, target = chain.must(None, price + abi(9000))
            pcode, _ = artifact(TOOLS / "build/out", "Bridge.sol", "PrecompilePriceBridge")
            return pcode + abi(21, ("b", committee([a for _, a in raw])), target)

        for name, init in (("ml_dsa_65", lambda: code + abi(21, ("b", pairs(keys)), verifier, 0)),
                           ("ecdsa", lambda: ecode + abi(21, ("b", committee([a for _, a in wallets])))),
                           ("precompile_9000", priced)):
            _, bridge = chain.must(None, init())
            m = chain.call(bridge, sel["digest(bytes32)"] + root)
            sign = (lambda s: s.sign(m)) if name != "ecdsa" else (lambda w: bytes.fromhex(cast("wallet", "sign", "--no-hash", "--private-key", w[0], "0x" + m.hex())[2:]))
            sigs = list(pool.map(sign, (signers if name != "ecdsa" else wallets)[:21]))
            args = lambda k: [root, ("b", bytes(range(k))), ("b", b"".join(sigs[:k]))]

            def cost(call):
                snap = chain.rpc("evm_snapshot")
                chain.rpc("anvil_setStorageAt", bridge, hex(0), "0x" + word(1).hex())
                gas, _ = chain.must(bridge, call)
                chain.rpc("evm_revert", snap)
                return gas

            submit = lambda k: sel["submit(bytes32,bytes,bytes)"] + abi(*args(k))
            out[name + "_k21"] = cost(submit(21))
            if name == "ml_dsa_65":
                with_keys = lambda k: sel["submitWithKeys(bytes32,bytes,bytes,bytes)"] + abi(*args(k), ("b", b"".join(s.blob for s in signers[:k])))
                gas = [cost(with_keys(k)) for k in (1, 2, 3, 4, 5, 6)]
                out["ml_dsa_65_keys_in_calldata_k6"] = gas[5]
                out["ml_dsa_65_keys_in_calldata_marginal"] = (gas[5] - gas[0]) // 5
        return out
    finally:
        chain.proc.kill()


def main():
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(6) as pool:
        signers = list(pool.map(lambda i: Signer(hashlib.sha256(b"qlink-bench-%d" % i).digest(), tmp), range(N)))
        for s in signers:
            s.blob = expand(s.pk)
        keys = ["0x" + hashlib.sha256(b"qlink-ecdsa-%d" % i).hexdigest() for i in range(N)]
        wallets = list(zip(keys, pool.map(lambda k: cast("wallet", "address", "--private-key", k), keys)))
        rows = [run(f, 8656 + i, signers, wallets, pool) for i, f in enumerate(("osaka", "amsterdam"))]
    write("next_fork.csv", rows)
    for key in rows[0]:
        print(key, *(r[key] for r in rows))


if __name__ == "__main__":
    main()
