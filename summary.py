"""Derived figures for the paper, from the CSVs only. Usage: python summary.py"""
import csv
import json
import statistics

from measure import OUT, write

read = lambda name: list(csv.DictReader(open(OUT / name, encoding="utf-8")))
quorum, alt, fork = read("quorum.csv"), read("alternatives.csv"), {r["rules"]: r for r in read("next_fork.csv")}
execute = {int(r["messages_in_batch"]): int(r["execute_gas"]) for r in read("execute.csv")}
rotation = {r["bridge"]: r for r in read("rotation.csv")}
binding = json.load(open(OUT / "binding.json"))
fees = sorted(int(r["base_fee_wei"]) for r in read("base_fees.csv"))
median, p95, top = statistics.median(fees), fees[int(0.95 * len(fees))], fees[-1]
limit = int(read("base_fees.csv")[0]["gas_limit"])


def at21(mode):
    return next(int(r["gas_used"]) for r in quorum if r["mode"] == mode and r["k"] == "21")


def row(name, k21, k21_next, best, storage, storage_next, approve, install):
    total = storage + approve + install
    out = {"scheme": name, "gas_k21": k21, "gas_k21_amsterdam": k21_next, "largest_k": best, "store_31_keys": storage,
           "store_31_keys_amsterdam": storage_next, "rotation_total": total}
    ecdsa = at21("ECDSA")
    out["times_ecdsa"] = round(k21 / ecdsa, 1)
    for b, e in execute.items():
        out[f"per_message_{b}"] = round(k21 / b + e)
        out[f"ratio_{b}"] = round((k21 / b + e) / (ecdsa / b + e), 2)
    out["block_share"] = round(k21 / limit, 3)
    for tag, fee in (("median", median), ("p95", p95)):
        out[f"quorum_eth_{tag}"] = round(k21 * fee / 1e18, 5)
        out[f"rotation_eth_{tag}"] = round(total * fee / 1e18, 5)
    return out


best = lambda mode: max(int(r["k"]) for r in quorum if r["mode"] == mode and r["accepted_under_cap"] == "True")
ecdsa, zk = rotation["ECDSA"], rotation["ZKNOX"]
through = binding["rotation_31_seats_through_registry"]
registry = 31 * (binding["register_gas_mean"] + binding["finalize_gas_mean"])
o, a = fork["osaka"], fork["amsterdam"]
rows = [row("ECDSA", at21("ECDSA"), int(a["ecdsa_k21"]), best("ECDSA"), 0, 0, int(ecdsa["approve_gas"]), int(ecdsa["install_gas"])),
        row("ML-DSA-65", at21("ML-DSA-65 ZKNOX, keys as code"), int(a["ml_dsa_65_k21"]), best("ML-DSA-65 ZKNOX, keys as code"),
            int(zk["new_key_storage_gas"]), 31 * int(a["expanded_key_storage_per_signer"]), through["approve"] + registry, through["install"])]
rows += [row(r["scheme"], int(r["gas_k21"]), int(r["gas_k21_amsterdam"] or 0) or "does not fit", int(r["largest_k_under_cap"]), int(r["key_storage_31"]),
             int(r["key_storage_31_amsterdam"]), int(r["rotation_approve"]), int(r["rotation_install"])) for r in alt]
write("schemes.csv", rows)
for r in rows:
    print(r)
print("registry for 31 keys", registry, through, "gwei", median / 1e9, p95 / 1e9, top / 1e9, "dearest dispute at top fee, ETH", max(int(r["challenge_gas"]) for r in read("challenge.csv")) * top / 1e18)
