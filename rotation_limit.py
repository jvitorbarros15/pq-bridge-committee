"""Smallest gas limit under which the hybrid gate's joint rotation succeeds. Usage: python rotation_limit.py

The receipt shows less gas than the transaction needs as its limit. This finds the least limit by
bisection, on a local chain under each set of rules, and repeats the Sepolia attempt that failed:
a limit of 1.1 times the receipt plus 100,000.
"""
from concurrent.futures import ProcessPoolExecutor

from alternatives import key_of
from dual import DESIGNS, F, L, artifact, deploy, out, rotation
from measure import Chain, write

ROTATE = artifact(out, "Dual.sol", "DualQuorum")[1]["rotate(bytes,uint256,bytes,uint256)"]


def least_limit(c, to, data):
    def attempt(limit=None):
        snap = c.rpc("evm_snapshot")
        result = c.send(to, data, limit)
        c.rpc("evm_revert", snap)
        return result
    _, receipt, _ = attempt()
    lo, hi = receipt, 2 * receipt
    while hi - lo > 1:
        mid = (lo + hi) // 2
        lo, hi = (lo, mid) if attempt(mid)[0] else (mid, hi)
    sepolia = int(receipt * 1.1) + 100_000
    ok, used, _ = attempt(sepolia)
    return {"receipt_gas": receipt, "least_limit": hi, "limit_over_receipt": round(hi / receipt, 3),
            "sepolia_limit": sepolia, "succeeds_at_sepolia_limit": ok, "gas_used_at_sepolia_limit": used}


def main():
    rows = []
    with ProcessPoolExecutor(6) as pool:
        fkeys = [k for k, _ in pool.map(key_of, [(F, i) for i in range(31)])]
        lkeys = [k for k, _ in pool.map(key_of, [(L, i) for i in range(83)])]
        fnew = [k for k, _ in pool.map(key_of, [(F, i) for i in range(31, 62)])]
        for rules, port in (("osaka", 8671), ("amsterdam", 8672)):
            c = Chain(port, False, rules)
            must = c.must

            def probe(to, data, c=c, must=must, rules=rules):
                if data[:4] == ROTATE and not any(r["rules"] == rules for r in rows):
                    rows.append({"rules": rules, **least_limit(c, to, data)})
                return must(to, data)
            c.must = probe
            try:
                nf, tf, nl, tl = DESIGNS["hybrid"]
                fb, lb, gate = deploy(c, fkeys[:nf], lkeys[:nl], tf, tl)
                rotation(c, pool, fb, lb, gate, fnew, lkeys[52:83], {}, rules)
            finally:
                c.proc.kill()
    write("rotation_limit.csv", rows)
    for r in rows:
        print(r)


if __name__ == "__main__":
    main()
