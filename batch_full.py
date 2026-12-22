"""Executes every message of a 256-message batch, under current and upcoming rules.

Half the messages pay new recipients and half pay recipients already credited in the batch.
Execution does not depend on the signature scheme, so one ECDSA quorum approves the root.
"""
import hashlib
import statistics

from measure import TOOLS, Chain, abi, artifact, cast, committee, word, write
from testnet_extra import execute, leaf, proof, tree

B, K = 256, 21


def main():
    out = TOOLS / "build/out"
    code, sel = artifact(out, "Bridge.sol", "EcdsaBridge")
    keys = ["0x" + hashlib.sha256(b"qlink-ecdsa-%d" % i).hexdigest() for i in range(K)]
    owners = [cast("wallet", "address", "--private-key", k) for k in keys]
    rows = []
    for rules, port in (("osaka", 8667), ("amsterdam", 8668)):
        c = Chain(port, False, rules)
        try:
            _, bridge = c.must(None, code + abi(K, ("b", committee(owners))))
            msgs = [(1, n, 31337, int(bridge, 16), 0xE0, 0xA0 + n % 128, 1000 + n) for n in range(B)]
            levels = tree([leaf(x) for x in msgs])
            root = levels[-1][0]
            m = c.call(bridge, sel["digest(bytes32)"] + root)
            sigs = [bytes.fromhex(cast("wallet", "sign", "--no-hash", "--private-key", k, "0x" + m.hex())[2:]) for k in keys]
            c.must(bridge, sel["submit(bytes32,bytes,bytes)"] + abi(root, ("b", bytes(range(K))), ("b", b"".join(sigs))))
            for n, x in enumerate(msgs):
                gas, _ = c.must(bridge, execute(root, x, proof(levels, n)))
                rows.append({"rules": rules, "message": n, "recipient": "new" if n < 128 else "recurring", "gas_used": gas})
            for n in (0, 200):
                got = c.call(bridge, sel["credited(address,address)"] + word(0xE0) + word(0xA0 + n % 128))
                assert int.from_bytes(got, "big") == (1000 + n) + (1000 + n + 128 if n < 128 else 1000 + n - 128)
        finally:
            c.proc.kill()
    write("execute_full.csv", rows)
    for rules in ("osaka", "amsterdam"):
        for kind in ("new", "recurring", None):
            g = [r["gas_used"] for r in rows if r["rules"] == rules and (kind is None or r["recipient"] == kind)]
            print(rules, kind or "all", "mean", round(statistics.mean(g)), "min", min(g), "max", max(g))


if __name__ == "__main__":
    main()
