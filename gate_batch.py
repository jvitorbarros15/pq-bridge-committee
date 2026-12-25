"""Cost per message of the hybrid gate: executes a whole batch through it, then spreads quorum and rotation.

Same batch as batch_full.py (128 new recipients, then the same 128 again), under both sets of rules.
Quorum and rotation come from dual.csv, storage of the Falcon keys from schemes.csv and the ECDSA
base from amortization.csv. Also checks how the transaction cap applies under the upcoming rules: with
the same 60M gas limit, the 21 + 21 quorum uses more gas than the cap in total but less in execution, and
31 + 31 signatures need more execution than the cap. The latter also runs under a limit without any cap
in force, the current rules on the uncapped chain, to show that the limit itself is large enough.
"""
import csv
import statistics
from concurrent.futures import ProcessPoolExecutor

from alternatives import key_of, sign
from dual import F, L, deploy, out
from measure import OUT, Chain, abi, artifact, write
from testnet_extra import execute, leaf, proof, tree

N, T, B = 31, 21, 256
read = lambda name: list(csv.DictReader(open(OUT / name, encoding="utf-8")))


def main():
    bsel = artifact(out, "Bridge.sol", "EcdsaBridge")[1]
    gsel = artifact(out, "Dual.sol", "DualQuorum")[1]
    half = lambda sg: (("b", bytes(range(len(sg)))), ("b", b"".join(sg)))
    runs, limits = [], []
    with ProcessPoolExecutor(6) as pool:
        fkeys, lkeys = ([k for k, _ in pool.map(key_of, [(s, i) for i in range(N)])] for s in (F, L))
        for rules, port in (("osaka", 8673), ("amsterdam", 8674)):
            c = Chain(port, False, rules)
            try:
                fb, lb, gate = deploy(c, fkeys, lkeys, T, T)
                cid = int(c.rpc("eth_chainId"), 16)
                msgs = [(1, n, cid, int(gate, 16), 0xE0, 0xA0 + n % 128, 1000 + n) for n in range(B)]
                levels = tree([leaf(x) for x in msgs])
                root = levels[-1][0]
                sf, sl = ([x[0] for x in pool.map(sign, [(s, i, [c.call(b, bsel["digest(bytes32)"] + root)]) for i in range(N)])] for s, b in ((F, fb), (L, lb)))
                quorum = gsel["submit(bytes32,bytes,bytes,bytes,bytes)"] + abi(root, *half(sf[:T]), *half(sl[:T]))
                every = gsel["submit(bytes32,bytes,bytes,bytes,bytes)"] + abi(root, *half(sf), *half(sl))
                for k, data in ((T, quorum), (N, every)):
                    snap = c.rpc("evm_snapshot")
                    ok, gas, _ = c.send(gate, data, 60_000_000)
                    limits.append({"rules": rules, "signatures_per_family": k, "gas_limit": 60_000_000, "accepted": ok, "gas_used": gas})
                    c.rpc("evm_revert", snap)
                # the same 31 + 31 signatures are valid: each half fits alone, and the gate then counts the root
                snap = c.rpc("evm_snapshot")
                alone = gsel["submit(bytes32,bytes,bytes,bytes,bytes)"] + abi(root, ("b", b""), ("b", b""), *half(sl))
                parts = [c.send(b, data, 60_000_000) for b, data in ((fb, bsel["submit(bytes32,bytes,bytes)"] + abi(root, *half(sf))), (gate, alone))]
                ok = all(p[0] for p in parts) and c.call(gate, gsel["accepted(bytes32)"] + root)[-1] == 1
                limits.append({"rules": rules, "signatures_per_family": "31, halves in two transactions", "gas_limit": 60_000_000, "accepted": ok, "gas_used": sum(p[1] for p in parts)})
                c.rpc("evm_revert", snap)
                c.must(gate, quorum)
                for n, x in enumerate(msgs):
                    gas, _ = c.must(gate, execute(root, x, proof(levels, n)))
                    runs.append({"rules": rules, "message": n, "recipient": "new" if n < 128 else "recurring", "gas_used": gas})
            finally:
                c.proc.kill()
    write("gate_execute.csv", runs)
    write("gate_cap.csv", limits)
    print(limits)
    dual = next(r for r in read("dual.csv") if r["design"] == "hybrid")
    falcon = next(r for r in read("schemes.csv") if r["scheme"] == F)
    base = {(r["rules"], r["recipient"], r["executed"], r["batches_per_rotation"]): int(r["gas_per_message"]) for r in read("amortization.csv") if r["scheme"] == "ECDSA"}
    rows = []
    for rules, store in (("osaka", "store_31_keys"), ("amsterdam", "store_31_keys_amsterdam")):
        q = int(dual[f"one_tx_{rules}"])
        rotation = int(falcon[store]) + sum(int(dual[f"rotation_{x}_{rules}"]) for x in ("lattice_half", "hash_half", "install"))
        for case in (k for k in base if k[0] == rules):
            _, who, u, r = case
            run = statistics.mean(x["gas_used"] for x in runs if x["rules"] == rules and x["recipient"] == who)
            gas = round(run + (q + (0 if r == "never" else rotation / int(r))) / int(u))
            rows.append({"rules": rules, "recipient": who, "executed": u, "batches_per_rotation": r, "execute": round(run), "quorum": q,
                         "rotation": rotation, "gas_per_message": gas, "times_ecdsa": round(gas / base[case], 2)})
    write("gate_amortization.csv", rows)
    for r in rows:
        print(r)


if __name__ == "__main__":
    main()
