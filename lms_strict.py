"""The attacks of lms_stall.py, and stronger ones, on the gate whose hash-based half spends leaves only for
roots the lattice quorum accepted (src/StrictLms.sol).

31 members, threshold 21, both sets of rules. As in lms_stall.py a broken family is simulated by signing
with the members' own keys, since the contract cannot tell a forgery from a signature.
  outsider:       signatures sent straight to the hash-based bridge, by a corrupt member or a forger.
  broken LMS:     a root without a lattice quorum; then a second approved root, still pending, used to
                  spend the leaves of the first.
  broken LMS, new roots keep coming: each new approved root is used to make the same pending root revert
                  again; with one approved root open at a time the forger can only complete that root.
  broken lattice: a root forged in the lattice half.
Each key has four real leaves under a random path.
"""
import hashlib
import json
import random
from concurrent.futures import ProcessPoolExecutor

from alternatives import key_of, lms, sign
from dual import F, deploy, err, out
from measure import Chain, abi, artifact, keccak, write

A, B, FAKE, R1, R2 = (hashlib.sha256(b"strict-root-%d" % i).digest() for i in range(5))
N, T, OTS, HEIGHT_20 = 31, 21, 3, 8
RULES = (("osaka", 8677), ("amsterdam", 8678))


class FourLeaves:
    def __init__(self, i):
        rng = random.Random(f"qlink-lms-four-leaves-{i}")
        self.I, q = rng.randbytes(16), rng.randrange(1 << 18) * 4
        self.q = [q + j for j in range(4)]
        self.x, tops = zip(*(lms.lmots_keygen(OTS, self.I, x, rng.randbytes(32)) for x in self.q))
        node = [lms.H(32, self.I + lms.u32str((1 << 20) + x) + lms.u16str(lms.D_LEAF) + k) for x, k in zip(self.q, tops)]
        up = [lms.H(32, self.I + lms.u32str(((1 << 20) + self.q[j]) // 2) + lms.u16str(lms.D_INTR) + node[j] + node[j + 1]) for j in (0, 2)]
        above = [rng.randbytes(32) for _ in range(18)]
        self.path = [[node[j ^ 1], up[1 - j // 2]] + above for j in range(4)]
        roots = {lms.lms_root_from(self.I, self.q[j], 20, 32, tops[j], self.path[j]) for j in range(4)}
        assert len(roots) == 1
        self.key = lms.u32str(HEIGHT_20) + lms.u32str(OTS) + self.I + roots.pop()

    def sign(self, message, j):
        ots = lms.lmots_sign(OTS, self.I, self.q[j], self.x[j], message, C=hashlib.sha256(self.I + message + bytes([j])).digest())
        sig = lms.u32str(self.q[j]) + ots + lms.u32str(HEIGHT_20) + b"".join(self.path[j])
        assert lms.lms_verify(message, sig, self.key)
        return sig


def attack(rules, port):
    members, checks = [FourLeaves(i) for i in range(N)], {}
    bsel, gsel, lsel = (artifact(out, *x)[1] for x in (("Bridge.sol", "EcdsaBridge"), ("Dual.sol", "DualQuorum"), ("StrictLms.sol", "StrictLmsBridge")))
    c = Chain(port, False, rules)
    try:
        fkeys = [key_of((F, i))[0] for i in range(N)]
        fb, lb, gate = deploy(c, fkeys, [m.key for m in members], T, T)
        digest = lambda b, r: c.call(b, bsel["digest(bytes32)"] + r)
        accepted = lambda b, r: c.call(b, gsel["accepted(bytes32)"] + r)[-1] == 1
        half = lambda ids, sg: (("b", bytes(ids)), ("b", b"".join(sg)))
        falcon = [sign((F, i, [digest(fb, r) for r in (A, B, FAKE, R1, R2)])) for i in range(T)]
        lattice = {r: half(range(T), [s[j] for s in falcon]) for j, r in enumerate((A, B, FAKE, R1, R2))}
        none = (("b", b""), ("b", b""))
        hashed = lambda r, j, ids=range(T): half(ids, [members[i].sign(digest(lb, r), j) for i in ids])
        to_gate = lambda r, first, second: gsel["submit(bytes32,bytes,bytes,bytes,bytes)"] + abi(r, *first, *second)
        direct = lambda fn, r, part: bsel[f"{fn}(bytes32,bytes,bytes)"] + abi(r, *part)
        spent = lambda i, j: any(c.call(lb, lsel["leafDigest(bytes32,uint256)"] + abi(keccak(members[i].key), members[i].q[j])))
        note = lambda text, ok: checks.__setitem__(f"{rules}: {text}", bool(ok))
        send_a, send_b = to_gate(A, lattice[A], hashed(A, 0)), to_gate(B, lattice[B], hashed(B, 1))

        snap = c.rpc("evm_snapshot")
        ok, plain, _ = c.send(gate, send_b)
        note("without an attack the gate accepts", ok and accepted(gate, B))
        c.rpc("evm_revert", snap)

        note("a corrupt member cannot spend its own leaf", c.reverts(lb, direct("contribute", FAKE, hashed(FAKE, 1, [0])), err("NotApproved()")))
        note("a forger cannot contribute 11 signatures", c.reverts(lb, direct("contribute", FAKE, hashed(FAKE, 1, range(11))), err("NotApproved()")))
        note("a forger cannot submit a whole quorum to the hash-based half", c.reverts(lb, direct("submit", FAKE, hashed(FAKE, 1)), err("NotApproved()")))
        note("broken LMS: a root without a lattice quorum is refused by the gate", c.reverts(gate, to_gate(FAKE, none, hashed(FAKE, 1)), err("BelowThreshold()")))
        for data in (to_gate(FAKE, none, hashed(FAKE, 1)), to_gate(FAKE, half(range(T - 1), [s[2] for s in falcon][:-1]), hashed(FAKE, 1))):
            assert not c.send(gate, data)[0]
        note("broken LMS: these attempts spend no leaf", not any(spent(i, 1) for i in range(T)))

        # A and B both carry lattice quorums and are pending. The forger completes A with leaves that B's signatures use.
        snap = c.rpc("evm_snapshot")
        ok, cost, _ = c.send(gate, to_gate(A, lattice[A], hashed(A, 1)))
        note("broken LMS: spending B's leaves takes an approved root and gets it accepted", ok and accepted(gate, A))
        note("broken LMS: B then reverts with LeafReused", c.reverts(gate, send_b, err("LeafReused()")))
        _, wasted, _ = c.send(gate, send_b)
        ok, _, _ = c.send(gate, to_gate(A, lattice[A], hashed(A, 2)))
        note("broken LMS: an accepted root spends no further leaf", not any(spent(i, 2) for i in range(T)))
        ok, again, _ = c.send(gate, to_gate(B, lattice[B], hashed(B, 2)))
        note("broken LMS: B is accepted with fresh leaves", ok and accepted(gate, B))
        c.rpc("evm_revert", snap)

        # The forger spends the leaf of one signer of B only: the other 20 signatures stay valid.
        snap = c.rpc("evm_snapshot")
        c.must(gate, to_gate(A, lattice[A], half(range(T), [members[i].sign(digest(lb, A), 1 if i == 0 else 3) for i in range(T)])))
        note("broken LMS: one spent leaf is enough to make B revert", c.reverts(gate, send_b, err("LeafReused()")))
        ok, _, _ = c.send(gate, to_gate(B, lattice[B], half(range(T), [members[i].sign(digest(lb, B), 2 if i == 0 else 1) for i in range(T)])))
        note("broken LMS: B is accepted once that member alone signs again", ok and accepted(gate, B))
        c.rpc("evm_revert", snap)

        # New approved roots keep arriving while B waits: each one lets the forger make B revert again.
        snap = c.rpc("evm_snapshot")
        reverts = 0
        for j, extra in enumerate((R1, R2)):
            pending = to_gate(B, lattice[B], hashed(B, j))
            c.must(gate, to_gate(extra, lattice[extra], hashed(extra, j)))
            reverts += c.reverts(gate, pending, err("LeafReused()"))
        note("broken LMS: with new approved roots arriving, the same root reverts each time", reverts == 2 and not accepted(gate, B))
        c.rpc("evm_revert", snap)

        # The forger front-runs B itself with other leaves: B is accepted, and the honest copy changes nothing.
        snap = c.rpc("evm_snapshot")
        c.must(gate, to_gate(B, lattice[B], hashed(B, 3)))
        ok, _, _ = c.send(gate, send_b)
        note("broken LMS: front-running B with forged signatures gets B accepted", ok and accepted(gate, B))
        note("broken LMS: the late honest copy spends no leaf", not any(spent(i, 1) for i in range(T)))
        c.rpc("evm_revert", snap)

        snap = c.rpc("evm_snapshot")
        c.must(fb, direct("submit", FAKE, lattice[FAKE]))
        note("broken lattice: a root forged there is not accepted by the gate", accepted(fb, FAKE) and not accepted(gate, FAKE))
        note("broken lattice: one hash-based signature short is refused", c.reverts(gate, to_gate(FAKE, none, hashed(FAKE, 1, range(T - 1))), err("BelowThreshold()")))
        ok, _, _ = c.send(gate, send_b)
        note("broken lattice: an honest root is accepted", ok and accepted(gate, B))
        c.rpc("evm_revert", snap)
    finally:
        c.proc.kill()
    return {"rules": rules, "leaves_spent": T, "attack_gas": cost, "root_accepted_by_attack": True, "reverted_submission_gas": wasted,
            "accepted_later_gas": again, "gas_without_attack": plain}, checks


def main():
    with ProcessPoolExecutor(2) as pool:
        done = list(pool.map(attack, *zip(*RULES)))
    checks = {k: v for _, c in done for k, v in c.items()}
    write("lms_strict.csv", [r for r, _ in done])
    write("lms_strict_checks.csv", [{"check": k, "passed": v} for k, v in checks.items()])
    for r, _ in done:
        print(r)
    print(json.dumps(checks, indent=1))
    assert all(checks.values())


if __name__ == "__main__":
    main()
