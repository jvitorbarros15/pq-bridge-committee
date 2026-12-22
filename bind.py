"""Tests and measures the optimistic key registry with the real verifier.

Usage: python bind.py             Osaka rules with the transaction cap
       python bind.py amsterdam   the same checks under Anvil's Amsterdam rules, without the cap
"""
import hashlib
import json
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

from measure import N, NULL_KEY, OUT, SENDER, TOOLS, Chain, Signer, abi, artifact, code_contract, committee, expand, forge, keccak, write

WINDOW, BOND, PARTS = 86400, 10**18, 37


def corrupt(blob, part):
    at = 38112 - 1 if part == 36 else part * 1056 + 32 + 1024 - 1
    return blob[:at] + bytes([blob[at] ^ 1]) + blob[at + 1:]


def main(fork="osaka"):
    chain, checks = Chain(8653 if fork == "osaka" else 8664, fork == "osaka", fork), {}
    try:
        build = TOOLS / "build/out"
        code, sel = artifact(build, "KeyRegistry.sol", "KeyRegistry")
        deploy, reg = chain.must(None, code + abi(BOND, WINDOW))
        store = lambda blob: tuple(chain.must(None, code_contract(x))[1] for x in (blob[:19056], blob[19056:]))
        err = lambda e: keccak(e.encode())[:4]
        E = {e: err(e) for e in ("PartIsCorrect()", "Closed()", "TooEarly()", "Exists()", "BadLength()", "NotApproved()", "NotCommitted()")}
        SENDER_WORD = int(SENDER, 16)
        reg_data = lambda pk, pair: sel["register(bytes,address,address)"] + abi(("b", pk), *pair)
        register = lambda pk, pair: chain.send(reg, reg_data(pk, pair), value=BOND)
        salt = keccak(b"salt")

        def challenge(pk, pair, part, committed=True):
            """Commits in its own block, then returns the reveal."""
            if committed:
                c = keccak(abi(SENDER_WORD, *pair, keccak(pk), part, salt))
                chain.must(reg, sel["commit(bytes32)"] + c)
                chain.rpc("evm_mine")
            return sel["challenge(address,address,bytes,uint256,bytes32)"] + abi(*pair, ("b", pk), part, salt)
        finalize = lambda h, pair: sel["finalize(bytes32,address,address)"] + abi(h, *pair)
        balance = lambda who: int(chain.rpc("eth_getBalance", who, "latest"), 16)

        with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(6) as pool:
            signers = list(pool.map(lambda i: Signer(hashlib.sha256(b"qlink-bind-%d" % i).digest(), tmp), range(N)))
            hashes = list(pool.map(lambda s: keccak(s.pk), signers))

            # a griefer claims the honest code pair under another key, before the honest registration
            pairs_ = [store(expand(s.pk)) for s in signers]
            assert register(signers[1].pk, pairs_[0])[0]
            assert chain.send(reg, challenge(signers[1].pk, pairs_[0], 0))[0]
            gas = [register(s.pk, p) for s, p in zip(signers, pairs_)]
            checks["a wrong claim on an honest code pair does not block it"] = gas[0][0]
            assert all(ok for ok, _, _ in gas)
            checks["same claim registered twice fails"] = not register(signers[0].pk, pairs_[0])[0]
            checks["no part of an honest key can be challenged (3 keys x 37 parts)"] = all(
                chain.reverts(reg, challenge(s.pk, p, part), E["PartIsCorrect()"]) for s, p in list(zip(signers, pairs_))[:3] for part in range(PARTS))

            rows, caught, only, burned = [], True, True, True
            for part in range(PARTS):
                pair = store(corrupt(expand(signers[0].pk), part))
                assert register(signers[0].pk, pair)[0]
                only &= chain.reverts(reg, challenge(signers[0].pk, pair, (part + 1) % PARTS), E["PartIsCorrect()"])
                dead, held = balance("0x" + "0" * 36 + "dead"), balance(reg)
                ok, cost, _ = chain.send(reg, challenge(signers[0].pk, pair, part))
                caught &= ok
                burned &= balance("0x" + "0" * 36 + "dead") - dead == BOND // 2 and held - balance(reg) == BOND
                rows.append({"part": part, "kind": "A_hat" if part < 30 else "t1" if part < 36 else "tr and layout", "challenge_gas": cost})
            checks["one wrong coefficient is caught in each of the 37 parts"] = caught
            pair = store(corrupt(expand(signers[0].pk), 5))
            assert register(signers[0].pk, pair)[0]
            checks["a challenge without a commitment is refused"] = chain.reverts(reg, challenge(signers[0].pk, pair, 5, committed=False), E["NotCommitted()"])
            reveal = challenge(signers[0].pk, pair, 5)
            other = "0x" + "11" * 20
            try:
                chain.rpc("eth_call", {"from": other, "to": reg, "data": "0x" + reveal.hex()}, "latest")
                copied = False
            except RuntimeError as e:
                copied = E["NotCommitted()"].hex() in str(e)
            checks["a reveal copied by another sender is refused"] = copied
            commit_gas = chain.must(reg, sel["commit(bytes32)"] + keccak(b"another commitment"))[0]
            checks["the committed challenger's reveal succeeds"] = chain.send(reg, reveal)[0]
            checks["a challenge to a correct part of a wrong key fails"] = only
            checks["half the bond is burned even if the author challenges first"] = burned
            checks["a revoked claim cannot be challenged again"] = chain.reverts(reg, challenge(signers[0].pk, pair, 36), E["Closed()"])
            null = store(NULL_KEY)
            assert register(signers[2].pk, null)[0]
            checks["the forgeable null expansion is caught"] = chain.send(reg, challenge(signers[2].pk, null, 0))[0]
            init = code_contract(expand(signers[3].pk)[:19056])
            stopless = (chain.must(None, init[:14] + b"\x5b" + init[15:])[1], pairs_[3][1])   # JUMPDEST in place of STOP
            checks["code without the STOP prefix cannot be registered"] = not register(signers[3].pk, stopless)[0]
            checks["no finalization inside the window"] = chain.reverts(reg, finalize(hashes[0], pairs_[0]), E["TooEarly()"])

            # real verifier behind a bridge that resolves keys through the registry
            zk = TOOLS / "src/zknox"
            _, helper = chain.must(None, bytes.fromhex((zk / "test/f1600_65_init.hex").read_text().strip().replace("0x", "")))
            vcode, _ = artifact(zk / "out", "ZKNOX_dilithium65.sol", "ZKNOX_dilithium65")
            _, verifier = chain.must(None, vcode + abi(helper))
            zcode, bsel = artifact(build, "Bridge.sol", "ZknoxBridge")
            make = lambda hs, t: chain.send(None, zcode + abi(t, ("b", committee(hs)), verifier, reg))
            checks["a bridge refuses keys that are not final"] = not make(hashes, 21)[0]

            weak_pk = signers[0].pk[:32] + bytes(1920)      # a well-formed FIPS 204 key with t1 = 0
            weak = store(expand(weak_pk))
            assert register(weak_pk, weak)[0]
            checks["a sound expansion of the weak key t1 = 0 passes every part"] = all(
                chain.reverts(reg, challenge(weak_pk, weak, part), E["PartIsCorrect()"]) for part in range(PARTS))

            chain.rpc("evm_increaseTime", WINDOW + 1)
            chain.rpc("evm_mine")
            checks["no challenge after the window"] = chain.reverts(reg, challenge(signers[0].pk, pairs_[0], 0), E["Closed()"])
            checks["a revoked claim cannot be finalized"] = chain.reverts(reg, finalize(hashes[2], null), E["Closed()"])
            final_gas = [chain.must(reg, finalize(h, p))[0] for h, p in zip(hashes, pairs_)]
            checks["a claim is finalized once"] = chain.reverts(reg, finalize(hashes[0], pairs_[0]), E["Closed()"])
            weak_hash = keccak(weak_pk)
            chain.must(reg, finalize(weak_hash, weak))
            withdraw, _ = chain.must(reg, sel["withdraw()"])
            checks["every bond is paid out"] = balance(reg) == 0

            ok, _, bridge = make(hashes, 21)
            assert ok
            submit = lambda b, root, ids, sigs: bsel["submit(bytes32,bytes,bytes)"] + abi(root, ("b", bytes(ids)), ("b", b"".join(sigs)))
            digest = lambda b, root: chain.call(b, bsel["digest(bytes32)"] + root)
            sign = lambda who, m: list(pool.map(lambda s: s.sign(m), who))
            new = committee(hashes[::-1])
            root = chain.call(bridge, bsel["rotationRoot(bytes,uint256)"] + abi(("b", new), 21))
            approve, _ = chain.must(bridge, submit(bridge, root, range(21), sign(signers[:21], digest(bridge, root))))
            install, _ = chain.must(bridge, bsel["rotate(bytes,uint256)"] + abi(("b", new), 21))
            batch = hashlib.sha256(b"after rotation").digest()
            after, _ = chain.must(bridge, submit(bridge, batch, range(21), sign(signers[::-1][:21], digest(bridge, batch))))
            checks["21-of-31 rotation and a batch by the new committee, end to end"] = True

            _, _, open_seat = make(hashes[:2] + [weak_hash], 1)
            fake = forge(digest(open_seat, batch), hashlib.shake_256(weak_pk).digest(64))
            checks["limit: anyone signs for a seat whose owner chose t1 = 0"] = chain.send(open_seat, submit(open_seat, batch, [2], [fake]))[0]

        tag = "" if fork == "osaka" else "_" + fork
        write(f"challenge{tag}.csv", rows)
        by = lambda k: [r["challenge_gas"] for r in rows if r["kind"] == k]
        summary = {"registry_deployment_gas": deploy, "commit_gas": commit_gas, "register_gas_mean": sum(g for _, g, _ in gas) // N, "finalize_gas_mean": sum(final_gas) // N, "withdraw_gas": withdraw,
                   **{f"challenge_gas_{k}": [min(by(k)), max(by(k))] for k in ("A_hat", "t1", "tr and layout")},
                   "rotation_31_seats_through_registry": {"approve": approve, "install": install, "next_batch": after}, "checks": checks}
        json.dump(summary, open(OUT / f"binding{tag}.json", "w"), indent=1)
        print(json.dumps(summary, indent=1))
        assert all(checks.values())
    finally:
        chain.proc.kill()


if __name__ == "__main__":
    main(*sys.argv[1:])
