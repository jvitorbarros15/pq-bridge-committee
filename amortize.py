"""Gas per executed message with rotation spread over batches, from the CSVs only.

per message = execute + (quorum + rotation / R) / U
U messages executed per batch of 256, R batches between full replacements of the 31 members.
Execution is the mean over new recipients in execute_full.csv, or over recipients already
credited in the rows marked recurring. Under the upcoming rules the
rotation is key storage, approval and installation under those rules, except ECDSA's installation, taken under current rules.
"""
import csv
import json
import statistics

from measure import OUT, write

read = lambda name: list(csv.DictReader(open(OUT / name, encoding="utf-8")))
schemes = {r["scheme"]: r for r in read("schemes.csv")}
alt = {r["scheme"]: r for r in read("alternatives.csv")}
rot = {r["bridge"]: r for r in read("rotation.csv")}
full = read("execute_full.csv")
binding = json.load(open(OUT / "binding_amsterdam.json"))
execute = {(rules, who): statistics.mean(int(r["gas_used"]) for r in full if r["rules"] == rules and r["recipient"] == who)
           for rules in ("osaka", "amsterdam") for who in ("new", "recurring")}
NAMES = ["ECDSA", "Falcon-512", "LMS W4 h20", "ML-DSA-44", "ML-DSA-65", "Falcon-1024"]


def install(s):
    if s == "ECDSA":
        return int(rot["ECDSA"]["install_gas"])
    if s == "ML-DSA-65":
        return binding["rotation_31_seats_through_registry"]["install"] + 31 * (binding["register_gas_mean"] + binding["finalize_gas_mean"])
    return int(alt[s]["rotation_install_amsterdam"])


rows = []
for rules in ("osaka", "amsterdam"):
    for s in NAMES:
        r = schemes[s]
        if rules == "osaka":
            q, rotation = int(r["gas_k21"]), int(r["rotation_total"])
        else:
            q = int(r["gas_k21_amsterdam"])
            rotation = int(r["store_31_keys_amsterdam"]) + q + install(s)
        cases = [("new", 256, None), ("new", 256, 1000), ("new", 256, 100), ("new", 256, 10), ("new", 64, None),
                 ("recurring", 256, None), ("recurring", 256, 100)]
        for who, u, rr in cases:
            rows.append({"rules": rules, "scheme": s, "recipient": who, "executed": u, "batches_per_rotation": rr or "never",
                         "gas_per_message": round(execute[rules, who] + (q + (rotation / rr if rr else 0)) / u),
                         "rotation_in_quorums": round(rotation / q, 2)})
case = lambda r: (r["rules"], r["recipient"], r["executed"], r["batches_per_rotation"])
base = {case(r): r["gas_per_message"] for r in rows if r["scheme"] == "ECDSA"}
for r in rows:
    r["times_ecdsa"] = round(r["gas_per_message"] / base[case(r)], 2)
write("amortization.csv", rows)
print("execute", {k: round(v) for k, v in execute.items()})
for r in rows:
    print(r)
