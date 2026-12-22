"""Rotation that replaces m of the 31 members, from the CSVs only.

The bridges reinstall the whole committee on rotation, so approval and installation do not shrink
with m; installation was measured with all 31 key contracts already deployed (alternatives.py
rotates to the same keys in reverse order). Only new key storage, and for ML-DSA-65 the registry
claims, scale with m. Installation rewrites all 31 entries, so it is an upper bound for a partial
one, and under the upcoming rules it is taken from current rules only for ECDSA.
Approval is the measured rotation approval under current rules and a 21-signature quorum under
the upcoming ones, so a full replacement matches schemes.csv and amortization.csv.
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
binding = {"osaka": json.load(open(OUT / "binding.json")), "amsterdam": json.load(open(OUT / "binding_amsterdam.json"))}
execute = {rules: statistics.mean(int(r["gas_used"]) for r in full if r["rules"] == rules and r["recipient"] == "new") for rules in ("osaka", "amsterdam")}
NAMES = ["ECDSA", "Falcon-512", "LMS W4 h20", "ML-DSA-44", "ML-DSA-65", "Falcon-1024"]


def parts(s, rules):
    """(fixed, per replaced member) gas of one rotation."""
    r = schemes[s]
    if rules == "amsterdam":
        q = int(r["gas_k21_amsterdam"])
    elif s == "ECDSA":
        q = int(rot["ECDSA"]["approve_gas"])
    elif s == "ML-DSA-65":
        q = binding["osaka"]["rotation_31_seats_through_registry"]["approve"]
    else:
        q = int(alt[s]["rotation_approve"])
    store = int(r["store_31_keys"] if rules == "osaka" else r["store_31_keys_amsterdam"]) / 31
    if s == "ECDSA":
        return q + int(rot["ECDSA"]["install_gas"]), 0
    if s == "ML-DSA-65":
        b = binding[rules]
        return q + b["rotation_31_seats_through_registry"]["install"], store + b["register_gas_mean"] + b["finalize_gas_mean"]
    return q + int(alt[s]["rotation_install" if rules == "osaka" else "rotation_install_amsterdam"]), store


rows = []
for rules in ("osaka", "amsterdam"):
    for s in NAMES:
        fixed, each = parts(s, rules)
        q = int(schemes[s]["gas_k21"] if rules == "osaka" else schemes[s]["gas_k21_amsterdam"])
        for m in (1, 3, 10, 31):
            rotation = fixed + m * each
            row = {"rules": rules, "scheme": s, "replaced": m, "rotation_gas": round(rotation), "rotation_in_quorums": round(rotation / q, 2)}
            for rr in (100, 10):
                row[f"gas_per_message_every_{rr}"] = round(execute[rules] + (q + rotation / rr) / 256)
            rows.append(row)
base = {(r["rules"], r["replaced"]): r for r in rows if r["scheme"] == "ECDSA"}
for r in rows:
    for rr in (100, 10):
        r[f"times_ecdsa_every_{rr}"] = round(r[f"gas_per_message_every_{rr}"] / base[r["rules"], r["replaced"]][f"gas_per_message_every_{rr}"], 2)
write("partial_rotation.csv", rows)
for r in rows:
    print(r)
