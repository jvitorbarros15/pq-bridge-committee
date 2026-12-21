"""21-of-31 quorum cost across versions of ZKNOX's verifier. Usage: python commits.py

Each version is a git worktree at C:/dev/qlink-tools/src/zk-<commit>, built with its own settings.
"""
import hashlib
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor

from measure import CAP, N, TOOLS, Chain, Signer, abi, artifact, code_contract, expand, pairs, write

VERSIONS = ["6a1b37a", "542cfe7", "10a1230", "a0bddbc", "742604e"]


def helpers(tree):
    """Candidate Keccak helpers, newest first: init code as shipped, or a runtime to wrap."""
    for name in ("f1600_65_init.hex", "f1600_65.hex", "f1600_170.hex"):
        f = tree / "test" / name
        if f.exists():
            code = bytes.fromhex(f.read_text().strip().replace("0x", ""))
            yield name, code if "init" in name else b"\x63" + len(code).to_bytes(4, "big") + bytes.fromhex("80600e6000396000f3") + code


def main():
    chain, rows = Chain(8655, False), []
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(6) as pool:
        try:
            signers = list(pool.map(lambda i: Signer(hashlib.sha256(b"qlink-bench-%d" % i).digest(), tmp), range(N)))
            keys = [tuple(chain.must(None, code_contract(x))[1] for x in (b[:19056], b[19056:])) for b in (expand(s.pk) for s in signers)]
            code, sel = artifact(TOOLS / "build/out", "Bridge.sol", "ZknoxBridge")
            root = hashlib.sha256(b"root-0").digest()
            for commit in VERSIONS:
                tree = TOOLS / "src" / ("zknox" if commit == VERSIONS[-1] else f"zk-{commit}")
                vcode, _ = artifact(tree / "out", "ZKNOX_dilithium65.sol", "ZKNOX_dilithium65")
                verifier = None
                for name, init in helpers(tree):
                    ok, _, helper = chain.send(None, init)
                    if ok:
                        ok, _, verifier = chain.send(None, vcode + abi(helper))
                        if ok:
                            break
                assert verifier and ok, commit
                _, bridge = chain.must(None, code + abi(1, ("b", pairs(keys)), verifier, 0))
                m = chain.call(bridge, sel["digest(bytes32)"] + root)
                sigs = list(pool.map(lambda s: s.sign(m), signers))
                gas = {}
                for k in range(1, N + 1):
                    snap = chain.rpc("evm_snapshot")
                    gas[k], _ = chain.must(bridge, sel["submit(bytes32,bytes,bytes)"] + abi(root, ("b", bytes(range(k))), ("b", b"".join(sigs[:k]))))
                    chain.rpc("evm_revert", snap)
                date = subprocess.run(["git", "-C", str(tree), "log", "-1", "--format=%cs"], capture_output=True, text=True).stdout.strip()
                rows.append({"commit": commit, "date": date, "keccak_helper": name, "gas_k21": gas[21],
                             "marginal_gas_per_signature": round((gas[31] - gas[1]) / 30), "largest_k_with_gas_below_cap": max(k for k in gas if gas[k] <= CAP)})
                print(*rows[-1].values())
            write("verifier_versions.csv", rows)
        finally:
            chain.proc.kill()


if __name__ == "__main__":
    main()
