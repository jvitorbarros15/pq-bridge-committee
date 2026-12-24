"""Cost per message of the hybrid gate: executes a whole batch through it, then spreads quorum and rotation.

Same batch as batch_full.py (128 new recipients, then the same 128 again), under both sets of rules.
Quorum and rotation come from dual.csv, storage of the Falcon keys from schemes.csv and the ECDSA
base from amortization.csv. Also sends the 21 + 21 quorum on a chain that enforces the transaction
cap under the upcoming rules, with a gas limit at the cap and above it.
"""
import csv
import statistics
from concurrent.futures import ProcessPoolExecutor

from alternatives import key_of, sign
from dual import F, L, deploy, out
from measure import CAP, OUT, Chain, abi, artifact, write
from testnet_extra import execute, leaf, proof, tree

N, T, B = 31, 21, 256
read = lambda name: list(csv.DictReader(open(OUT / name, encoding="utf-8")))


def main():
    bsel = artifact(out, "Bridge.sol", "EcdsaBridge")[1]
    gsel = artifact(out, "Dual.sol", "DualQuorum")[1]
    half = lambda sg: (("b", bytes(range(T))), ("b", b"".join(sg)))
    runs, limits = [], []
    with ProcessPoolExecutor(6) as pool:
        fkeys, lkeys = ([k for k, _ in pool.map(key_of, [(s, i) for i in range(N)])] for s in (F, L))
        for rules, port, capped in (("osaka", 8673, False), ("amsterdam", 8674, False), ("amsterdam", 8675, True)):
            c = Chain(port, capped, rules)
            if capped:
                c.limit = 10**8 if rules == "amsterdam" else CAP
            try:
                fb, lb, gate = deploy(c, fkeys, lkeys, T, T)
                cid = int(c.rpc("eth_chainId"), 16)
                msgs = [(1, n, cid, int(gate, 16), 0xE0, 0xA0 + n % 128, 1000 + n) for n in range(B)]
                levels = tree([leaf(x) for x in msgs])
                root = levels[-1][0]
                sf, sl = ([x[0] for x in pool.map(sign, [(s, i, [c.call(b, bsel["digest(bytes32)"] + root)]) for i in range(T)])] for s, b in ((F, fb), (L, lb)))
                quorum = gsel["submit(bytes32,bytes,bytes,bytes,bytes)"] + abi(root, *half(sf), *half(sl))
                if capped:
                    for limit in (CAP, 24_000_000):
                        snap = c.rpc("evm_snapshot")
                        ok, gas, _ = c.send(gate, quorum, limit)
                        limits.append({"rules": rules, "gas_limit": limit, "accepted": ok, "gas_used": gas})
                        c.rpc("evm_revert", snap)
                    continue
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
