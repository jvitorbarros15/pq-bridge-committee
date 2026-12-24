"""What a year of the committee changes and deliveries in bridge_activity.csv would cost under each scheme, from the CSVs only.

Quorums are ours, 21 signatures, whatever the size of the real committee; keys count one by one, as observed.
observed: one quorum per delivery transaction, as these bridges work today.
batched: all messages between two committee changes share batches of 256, or of a day if changes are rarer.
"keys sent" is an estimate: every signature carries its expanded key, over several transactions, and none is stored.
Execution of the messages is left out, since it does not depend on the scheme. Usage: python workload.py
"""
import csv
import json
from math import ceil

from measure import OUT, write

read = lambda name: list(csv.DictReader(open(OUT / name, encoding="utf-8")))
schemes = {r["scheme"]: r for r in read("schemes.csv")}
alt = {r["scheme"]: r for r in read("alternatives.csv")}
registry = {rules: json.load(open(OUT / name)) for rules, name in (("osaka", "binding.json"), ("amsterdam", "binding_amsterdam.json"))}
SENT = "ML-DSA-65, keys sent"
NAMES = ["Falcon-512", "LMS W4 h20", "ML-DSA-44", "ML-DSA-65", "Falcon-1024", SENT]
YEAR = 364


def costs(rules, s):
    """Quorum, storage of one key with its registry steps, and installation of a committee."""
    if s == SENT:
        q, _, install = costs(rules, "ML-DSA-65")
        return 21 * next(int(r["ml_dsa_65_keys_in_calldata_marginal"]) for r in read("next_fork.csv") if r["rules"] == rules), 0, install
    osaka, reg = rules == "osaka", registry[rules]
    r, (q, store) = schemes[s], ("gas_k21", "store_31_keys") if osaka else ("gas_k21_amsterdam", "store_31_keys_amsterdam")
    q, key = int(r[q]), int(r[store]) / 31
    if s == "ML-DSA-65":
        return q, key + reg["register_gas_mean"] + reg["finalize_gas_mean"], reg["rotation_31_seats_through_registry"]["install"]
    return q, key, int(r["rotation_total"]) - int(r["store_31_keys"]) - q if osaka else int(alt[s]["rotation_install_amsterdam"])


rows = []
for b in read("bridge_activity.csv"):
    changes = [r for r in read("bridge_rotations.csv") if r["bridge"] == b["bridge"]]
    updates, new_keys, messages = int(b["committee_updates"]), int(b["new_keys"]), int(b["messages"])
    batches = sum(ceil(int(r["messages_until_next"]) / 256) for r in changes) if updates > YEAR / 2 else max(YEAR, ceil(messages / 256))
    for mode, quorums in (("observed", int(b["delivery_transactions"])), ("batched", batches)):
        for rules in ("osaka", "amsterdam"):
            base = None
            for s in NAMES:
                q, key, install = costs(rules, s)
                parts = {"deliveries": quorums * q, "updates": updates * (q + install), "keys": new_keys * key}
                total = sum(parts.values())
                base = base or total
                rows.append({"bridge": b["bridge"], "mode": mode, "rules": rules, "scheme": s, "quorums": quorums, "updates": updates, "new_keys": new_keys,
                             "total_billion_gas": round(total / 1e9, 2), "key_share": round(parts["keys"] / total, 3), "times_falcon512": round(total / base, 2)})
write("bridge_workload.csv", rows)
for r in rows:
    print(*r.values())
