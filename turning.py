"""How often a committee must be replaced for rotation to lead the cost per message, from the CSVs only.

largest: rotation / R exceeds both the quorum and the execution of the batch. majority: it exceeds their sum.
R is the number of batches between full replacements; each entry is the largest whole R that qualifies.
"""
import csv

from measure import OUT, write

read = lambda name: list(csv.DictReader(open(OUT / name, encoding="utf-8")))
execute = {(r["rules"], r["recipient"]): 0 for r in read("execute_full.csv")}
for k in execute:
    gas = [int(r["gas_used"]) for r in read("execute_full.csv") if (r["rules"], r["recipient"]) == k]
    execute[k] = sum(gas) / len(gas)
quorum = {}
for r in (x for x in read("schemes.csv") if x["gas_k21_amsterdam"].isdigit()):
    quorum["osaka", r["scheme"]], quorum["amsterdam", r["scheme"]] = int(r["gas_k21"]), int(r["gas_k21_amsterdam"])
rotation = {(r["rules"], r["scheme"]): int(r["rotation_gas"]) for r in read("partial_rotation.csv") if r["replaced"] == "31"}
gate = {(r["rules"], r["recipient"]): r for r in read("gate_amortization.csv")}
rows = []
for rules in ("osaka", "amsterdam"):
    for who, u in (("new", 256), ("recurring", 256), ("new", 64)):
        g = gate[rules, who]
        cases = {s: (quorum[rules, s], rotation[rules, s], execute[rules, who]) for r, s in rotation if r == rules and s != "ECDSA"}
        cases["Falcon-512 and LMS"] = (int(g["quorum"]), int(g["rotation"]), int(g["execute"]))
        for s, (q, rot, e) in cases.items():
            rows.append({"rules": rules, "recipient": who, "executed": u, "scheme": s,
                         "largest": int(rot / max(q, u * e)), "majority": int(rot / (q + u * e))})
write("turning.csv", rows)
for r in rows:
    print(*r.values())
