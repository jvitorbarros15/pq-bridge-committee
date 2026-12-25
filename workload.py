"""What a year of the committee changes and deliveries in bridge_activity.csv would cost under each scheme, from the CSVs only.

Keys count one by one, as observed.
own: one quorum per delivery transaction, with the mean number of signatures the bridge checks (bridge_quorums.csv) and its
mean committee size. Quorum gas is a line through our measurements at 1 to 31 signatures; the extra gas of the upcoming
rules, measured at 21, grows with the signatures; installation grows with the members.
observed: the same with our 21 of 31, whatever the size of the real committee.
batched: our 21 of 31, all messages between two committee changes share batches of 256, or of a day if changes are rarer.
"keys sent" is an estimate: every signature carries its expanded key, over several transactions, and none is stored.
Execution of the messages is left out, since it does not depend on the scheme. Usage: python workload.py
"""
import csv
import json
import statistics
from math import ceil

from measure import OUT, write

read = lambda name: list(csv.DictReader(open(OUT / name, encoding="utf-8")))
schemes = {r["scheme"]: r for r in read("schemes.csv")}
alt = {r["scheme"]: r for r in read("alternatives.csv")}
registry = {rules: json.load(open(OUT / name)) for rules, name in (("osaka", "binding.json"), ("amsterdam", "binding_amsterdam.json"))}
SENT = "ML-DSA-65, keys sent"
NAMES = ["Falcon-512", "LMS W4 h20", "ML-DSA-44", "ML-DSA-65", "Falcon-1024", SENT]
YEAR = 364


def line(s):
    """Quorum gas under the current rules as a line in the number of signatures."""
    rows = read("quorum.csv") if s == "ML-DSA-65" else read("alternatives_quorum.csv")
    x, y = zip(*((int(r["k"]), int(r["gas_used"])) for r in rows if r["mode"] == ("ML-DSA-65 ZKNOX, keys as code" if s == "ML-DSA-65" else s)))
    fit = statistics.linear_regression(x, y)
    worst = max(abs(fit.slope * a + fit.intercept - b) / b for a, b in zip(x, y) if a >= 13)
    assert len(x) == 31 and worst < 0.02, (s, len(x), worst)
    return fit


LINES = {s: line(s) for s in NAMES if s != SENT}


def costs(rules, s, k=21, n=31):
    """Quorum, storage of one key with its registry steps, and installation of a committee."""
    if s == SENT:
        _, _, install = costs(rules, "ML-DSA-65", k, n)
        return k * next(int(r["ml_dsa_65_keys_in_calldata_marginal"]) for r in read("next_fork.csv") if r["rules"] == rules), 0, install
    osaka, reg = rules == "osaka", registry[rules]
    r, (q, store) = schemes[s], ("gas_k21", "store_31_keys") if osaka else ("gas_k21_amsterdam", "store_31_keys_amsterdam")
    q, key = int(r[q]), int(r[store]) / 31
    install = int(r["rotation_total"]) - int(r["store_31_keys"]) - q if osaka else int(alt[s]["rotation_install_amsterdam"]) if s != "ML-DSA-65" else 0
    if s == "ML-DSA-65":
        key, install = key + reg["register_gas_mean"] + reg["finalize_gas_mean"], reg["rotation_31_seats_through_registry"]["install"]
    if k != 21:
        q = LINES[s].slope * k + LINES[s].intercept + (q - int(r["gas_k21"])) * k / 21
    return q, key, install * n / 31


rows = []
for b in read("bridge_activity.csv"):
    changes = [r for r in read("bridge_rotations.csv") if r["bridge"] == b["bridge"]]
    updates, new_keys, messages = int(b["committee_updates"]), int(b["new_keys"]), int(b["messages"])
    batches = sum(ceil(int(r["messages_until_next"]) / 256) for r in changes) if updates > YEAR / 2 else max(YEAR, ceil(messages / 256))
    deliveries = int(b["delivery_transactions"])
    own = (statistics.mean(int(r["checked"]) for r in read("bridge_quorums.csv") if r["bridge"] == b["bridge"]), statistics.mean(int(r["members"]) for r in changes))
    for mode, quorums, size in (("own", deliveries, own), ("observed", deliveries, (21, 31)), ("batched", batches, (21, 31))):
        for rules in ("osaka", "amsterdam"):
            base = None
            for s in NAMES:
                q, key, install = costs(rules, s, *size)
                parts = {"deliveries": quorums * q, "updates": updates * (q + install), "keys": new_keys * key}
                total = sum(parts.values())
                base = base or total
                rows.append({"bridge": b["bridge"], "mode": mode, "rules": rules, "scheme": s, "signatures": round(size[0], 2), "members": round(size[1], 1), "quorums": quorums, "updates": updates, "new_keys": new_keys,
                             "total_billion_gas": round(total / 1e9, 2), "key_share": round(parts["keys"] / total, 3), "times_falcon512": round(total / base, 2)})
write("bridge_workload.csv", rows)
for r in rows:
    print(*r.values())
