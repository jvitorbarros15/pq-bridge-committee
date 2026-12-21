"""Third Sepolia round: the hybrid and split quorums of dual.py on the upcoming rules.

python testnet_dual.py rehearse | send
Reuses the Falcon-512 verifier of testnet.py and the 31 Falcon-512 key contracts of testnet_extra.py.
Whether the hybrid quorum fits in one transaction is decided by eth_estimateGas on the node in use;
if it does not, its two halves are sent as two transactions.
"""
import json
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor

from alternatives import FALCON, bytes_array, falcon_committee, key_of, sign
from dual import DESIGNS, F, L, LMS_SIG, ROOT
from measure import CAP, abi, artifact, keccak, write
from testnet import HOME, PUBLIC, TOOLS, Wallet

DONE_BEFORE = 129 + 68
LMS_FIRST = 60   # LMS test keys not used in any earlier round


class Later(Wallet):
    def signed(self, nonce, *rest):
        return super().signed(nonce + DONE_BEFORE, *rest)

    def fits(self, to, data):
        try:
            return int(self.rpc("eth_estimateGas", {"from": self.me, "to": to, "data": "0x" + data.hex()}), 16)
        except RuntimeError:
            return None


def run(w, first, extra):
    out = TOOLS / "build/out"
    bsel = artifact(out, "Bridge.sol", "EcdsaBridge")[1]
    gsel = artifact(out, "Dual.sol", "DualQuorum")[1]
    verifier = first[f"{F} verifier"]["receipt"]["contractAddress"]
    fcode = [extra[f"{F} key {i}"]["receipt"]["contractAddress"] for i in range(31)]
    checks, rows = {}, []
    with ProcessPoolExecutor(6) as pool:
        fkeys = [k for k, _ in pool.map(key_of, [(F, i) for i in range(31)])]
        lkeys = [k for k, _ in pool.map(key_of, [(L, LMS_FIRST + i) for i in range(52)])]
        start = {"hybrid": 0, "split": 31}
        for name, (nf, tf, nl, tl) in DESIGNS.items():
            lk = lkeys[start[name] : start[name] + nl]
            listed = falcon_committee([(keccak(k), a) for k, a in zip(fkeys[:nf], fcode[:nf])])
            fb, lb = w.deploy((f"{name}: Falcon-512 bridge, {tf} of {nf}", artifact(out, "Falcon.sol", "FalconBridge")[0] + abi(tf, ("b", listed), verifier, 2 * FALCON[F][0])),
                              (f"{name}: LMS bridge, {tl} of {nl}", artifact(out, "Lms.sol", "LmsBridge")[0] + abi(tl, ("b", bytes_array(lk)), LMS_SIG)))
            (gate,) = w.deploy((f"{name}: dual quorum gate", artifact(out, "Dual.sol", "DualQuorum")[0] + abi(fb, lb)))
            mf, ml = (w.call(b, bsel["digest(bytes32)"] + ROOT) for b in (fb, lb))
            sf = [x[0] for x in pool.map(sign, [(F, i, [mf]) for i in range(tf)])]
            sl = [x[0] for x in pool.map(sign, [(L, LMS_FIRST + start[name] + i, [ml]) for i in range(tl)])]
            half = lambda ids, sg: (("b", bytes(ids)), ("b", b"".join(sg)))
            both = gsel["submit(bytes32,bytes,bytes,bytes,bytes)"] + abi(ROOT, *half(range(tf), sf), *half(range(tl), sl))
            label = f"{name}: both quorums in one transaction"
            est = None if label in w.done else w.fits(gate, both)
            one = label in w.done or est is not None
            if one:
                w.send([(label, gate, both, est and est * 12 // 10, 0)])
            else:
                w.send([(f"{name}: lattice quorum alone", fb, bsel["submit(bytes32,bytes,bytes)"] + abi(ROOT, *half(range(tf), sf)), CAP, 0)])
                checks[f"{name}: not accepted with the lattice half only"] = w.call(gate, gsel["accepted(bytes32)"] + ROOT)[-1] == 0
                w.send([(f"{name}: hash-based quorum alone", lb, bsel["submit(bytes32,bytes,bytes)"] + abi(ROOT, *half(range(tl), sl)), CAP, 0)])
            checks[f"{name}: accepted"] = w.call(gate, gsel["accepted(bytes32)"] + ROOT)[-1] == 1
            rows.append({"design": name, "one_transaction": one, "estimate": est})
    print(json.dumps(checks, indent=1), rows)
    assert all(checks.values())


def main(mode):
    first = json.loads((HOME / "sepolia.json").read_text())
    extra = json.loads((HOME / "sepolia_extra.json").read_text())
    if mode == "rehearse":
        log = HOME / "rehearsal_dual.json"
        log.unlink(missing_ok=True)
        node = subprocess.Popen([str(TOOLS / "foundry/anvil.exe"), "--port", "8673", "--hardfork", "amsterdam", "--fork-url", PUBLIC, "--silent"])
        try:
            time.sleep(8)
            w = Later("http://127.0.0.1:8673", log)
            run(w, first, extra)
            print(len(w.done), "transactions,", sum(int(d["receipt"]["gasUsed"], 16) for d in w.done.values()), "gas")
        finally:
            node.kill()
    elif mode == "send":
        expected = {k: int(d["receipt"]["gasUsed"], 16) for k, d in json.loads((HOME / "rehearsal_dual.json").read_text()).items()}
        w = Later(PUBLIC, HOME / "sepolia_dual.json", expected)
        run(w, first, extra)
        write("testnet_dual.csv", [{"transaction": k, "hash": d["hash"], "block": int(d["receipt"]["blockNumber"], 16), "contract": d["receipt"]["contractAddress"] or "",
                                    "gas_used": int(d["receipt"]["gasUsed"], 16), "gas_rehearsed": expected.get(k, "")} for k, d in w.done.items()])


if __name__ == "__main__":
    main(sys.argv[1])
