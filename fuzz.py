"""Random public keys and random corruptions against partIsCorrect. Usage: python fuzz.py [keys] [corruptions]"""
import json
import random
import sys

from measure import OUT, TOOLS, Chain, abi, artifact, expand

KEYS, FLIPS = (int(x) for x in (sys.argv[1:] or [150, 3000]))
A, B = "0x" + "a1" * 20, "0x" + "b2" * 20
rng = random.Random(11)
chain = Chain(8654, False)
try:
    code, sel = artifact(TOOLS / "build/out", "KeyRegistry.sol", "KeyRegistry")
    _, reg = chain.must(None, code + abi(0, 1))

    def correct(blob, pk, part):
        tx = {"to": reg, "data": "0x" + (sel["partIsCorrect(address,address,bytes,uint256)"] + abi(A, B, ("b", pk), part)).hex()}
        put = {A: {"code": "0x00" + blob[:19056].hex()}, B: {"code": "0x00" + blob[19056:].hex()}}
        return int(chain.rpc("eth_call", tx, "latest", put), 16) == 1

    keys = [rng.randbytes(1952) for _ in range(KEYS)]
    blobs = [expand(pk) for pk in keys]
    false_alarms = sum(not correct(b, pk, p) for b, pk in zip(blobs, keys) for p in range(37))
    missed = misplaced = 0
    for _ in range(FLIPS):
        i, at = rng.randrange(KEYS), rng.randrange(38112)
        bad = bytearray(blobs[i])
        bad[at] ^= 1 << rng.randrange(8)
        part = 36 if at >= 38016 or at % 1056 < 32 else at // 1056
        missed += correct(bytes(bad), keys[i], part)
        misplaced += not correct(bytes(bad), keys[i], rng.choice([p for p in range(37) if p != part]))
    result = {"random_keys": KEYS, "honest_parts_checked": KEYS * 37, "false_alarms": false_alarms,
              "random_bit_flips": FLIPS, "missed": missed, "blamed_on_a_correct_part": misplaced}
    json.dump(result, open(OUT / "fuzz.json", "w"), indent=1)
    print(result)
    assert not (false_alarms or missed or misplaced)
finally:
    chain.proc.kill()
