"""Stalling the first version of the hybrid gate by using up LMS leaves (src/Dual.sol, src/GatedLms.sol).
lms_strict.py repeats the attack on the version that replaced it.

The bridge records the digest accepted at each leaf and refuses a second digest there. contribute()
records a leaf from a single signature, so whoever can sign for a member can spend a leaf that a
pending quorum uses. Two attackers, 31 members, threshold 21, under both sets of rules:

corrupt member: one member spends its own leaf; no scheme is broken.
broken LMS:     the attacker signs for 11 honest members. The contract cannot tell a forgery from a
                signature, so the test signs with the members' own keys.

Each key has two real leaves under a random path, so honest members can sign again.
"""
import hashlib
import json
import random
from concurrent.futures import ProcessPoolExecutor

from alternatives import key_of, lms, sign
from dual import F, deploy, err, out
from measure import Chain, abi, artifact, write

ROOT, OTHER, OTHER2 = (hashlib.sha256(b"stall-root-%d" % i).digest() for i in range(3))
N, T, OTS, HEIGHT_20 = 31, 21, 3, 8


class TwoLeaves:
    def __init__(self, i):
        rng = random.Random(f"qlink-lms-two-leaves-{i}")
        self.I, q = rng.randbytes(16), rng.randrange(1 << 19) * 2
        self.q = (q, q + 1)
        self.x, tops = zip(*(lms.lmots_keygen(OTS, self.I, x, rng.randbytes(32)) for x in self.q))
        node = [lms.H(32, self.I + lms.u32str((1 << 20) + x) + lms.u16str(lms.D_LEAF) + k) for x, k in zip(self.q, tops)]
        above = [rng.randbytes(32) for _ in range(19)]
        self.path = [[node[1]] + above, [node[0]] + above]
        roots = {lms.lms_root_from(self.I, self.q[j], 20, 32, tops[j], self.path[j]) for j in (0, 1)}
        assert len(roots) == 1
        self.key = lms.u32str(HEIGHT_20) + lms.u32str(OTS) + self.I + roots.pop()

    def sign(self, message, j):
        ots = lms.lmots_sign(OTS, self.I, self.q[j], self.x[j], message, C=hashlib.sha256(self.I + message).digest())
        sig = lms.u32str(self.q[j]) + ots + lms.u32str(HEIGHT_20) + b"".join(self.path[j])
        assert lms.lms_verify(message, sig, self.key)
        return sig


def main():
    members = [TwoLeaves(i) for i in range(N)]
    rows, checks = [], {}
    bsel = artifact(out, "Bridge.sol", "EcdsaBridge")[1]
    gsel = artifact(out, "Dual.sol", "DualQuorum")[1]
    with ProcessPoolExecutor(6) as pool:
        fkeys = [k for k, _ in pool.map(key_of, [(F, i) for i in range(N)])]
        for rules, port in (("osaka", 8671), ("amsterdam", 8672)):
            c = Chain(port, False, rules)
            try:
                fb, lb, gate = deploy(c, fkeys, [m.key for m in members], T, T, ("GatedLms.sol", "GatedLmsBridge"))
                digest = lambda b, r: c.call(b, bsel["digest(bytes32)"] + r)
                accepted = lambda b, r: c.call(b, gsel["accepted(bytes32)"] + r)[-1] == 1
                half = lambda ids, sg: (("b", bytes(ids)), ("b", b"".join(sg)))
                lattice = [x[0] for x in pool.map(sign, [(F, i, [digest(fb, ROOT)]) for i in range(T)])]
                ls = lambda ids, r, j: [members[i].sign(digest(lb, r), j) for i in ids]
                both = lambda ids, sg: gsel["submit(bytes32,bytes,bytes,bytes,bytes)"] + abi(ROOT, *half(range(T), lattice), *half(ids, sg))
                contribute = lambda r, ids, sg: bsel["contribute(bytes32,bytes,bytes)"] + abi(r, *half(ids, sg))
                first = range(T)
                pending = both(first, ls(first, ROOT, 0))

                snap = c.rpc("evm_snapshot")
                ok, plain, _ = c.send(gate, pending)
                checks[f"{rules}: without an attack the gate accepts"] = ok and accepted(gate, ROOT)
                c.rpc("evm_revert", snap)

                snap = c.rpc("evm_snapshot")
                attack = c.must(lb, contribute(OTHER, [0], ls([0], OTHER, 0)))[0]
                checks[f"{rules}: corrupt member: the pending quorum reverts with LeafReused"] = c.reverts(gate, pending, err("LeafReused()"))
                ok, wasted, _ = c.send(gate, pending)
                checks[f"{rules}: corrupt member: neither half is recorded"] = not ok and not accepted(fb, ROOT) and not accepted(lb, ROOT)
                alone = bsel["submit(bytes32,bytes,bytes)"] + abi(ROOT, *half(first, ls(first, ROOT, 0)))
                checks[f"{rules}: corrupt member: a quorum sent to the LMS bridge alone reverts too"] = c.reverts(lb, alone, err("LeafReused()"))
                rest = range(1, T + 1)
                ok, again, _ = c.send(gate, both(rest, ls(rest, ROOT, 0)))
                checks[f"{rules}: corrupt member: 21 others are accepted"] = ok and accepted(gate, ROOT)
                rows.append({"rules": rules, "attacker": "corrupt member", "leaves_spent": 1, "attack_gas": attack,
                             "reverted_submission_gas": wasted, "accepted_later_gas": again, "gas_without_attack": plain})
                c.rpc("evm_revert", snap)

                snap = c.rpc("evm_snapshot")
                hit = range(N - T + 1)
                attack = c.must(lb, contribute(OTHER, hit, ls(hit, OTHER, 0)))[0]
                checks[f"{rules}: broken LMS: the pending quorum reverts with LeafReused"] = c.reverts(gate, pending, err("LeafReused()"))
                _, wasted, _ = c.send(gate, pending)
                left = range(N - T + 1, N)
                c.must(lb, contribute(ROOT, left, ls(left, ROOT, 0)))
                checks[f"{rules}: broken LMS: the 20 members left are too few"] = not accepted(lb, ROOT)
                forged = list(range(T))
                sg = ls(forged[:N - T + 1], OTHER, 0) + ls(forged[N - T + 1:], OTHER, 1)
                c.must(lb, contribute(OTHER, forged, sg))
                checks[f"{rules}: broken LMS: a root forged in the hash-based half is not accepted by the gate"] = accepted(lb, OTHER) and not accepted(gate, OTHER)
                inner = c.rpc("evm_snapshot")
                ok, again, _ = c.send(gate, both(first, ls(first, ROOT, 1)[:N - T + 1] + ls(range(N - T + 1, T), ROOT, 0)))
                checks[f"{rules}: broken LMS: the honest members get through with fresh leaves if the attacker stops"] = ok and accepted(gate, ROOT)
                c.rpc("evm_revert", inner)
                c.must(lb, contribute(OTHER2, hit, ls(hit, OTHER2, 1)))
                checks[f"{rules}: broken LMS: spending the fresh leaves too stalls the gate again"] = c.reverts(
                    gate, both(first, ls(first, ROOT, 1)[:N - T + 1] + ls(range(N - T + 1, T), ROOT, 0)), err("LeafReused()"))
                rows.append({"rules": rules, "attacker": "broken LMS", "leaves_spent": len(hit), "attack_gas": attack,
                             "reverted_submission_gas": wasted, "accepted_later_gas": again, "gas_without_attack": plain})
                c.rpc("evm_revert", snap)
            finally:
                c.proc.kill()
    write("lms_stall.csv", rows)
    write("lms_stall_checks.csv", [{"check": k, "passed": v} for k, v in checks.items()])
    for r in rows:
        print(r)
    print(json.dumps(checks, indent=1))
    assert all(checks.values())


if __name__ == "__main__":
    main()
