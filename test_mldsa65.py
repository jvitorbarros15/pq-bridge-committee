"""Checks expand() against the expanded keys shipped with ZKNOX, at all three levels. Usage: python test_mldsa65.py"""
import json
from pathlib import Path

from mldsa65 import expand

KAT = Path(__file__).resolve().parent / "tools/src/zknox/test/KAT"
raw = lambda x: bytes.fromhex(x.removeprefix("0x"))
for name, size, files in (("ML-DSA-44", 1312, ["noble44"]), ("ML-DSA-65", 1952, ["mldsa65_vectors", "noble65"]), ("ML-DSA-87", 2592, ["mldsa87_vectors", "noble87"])):
    keys = {}
    for f in files:
        d = json.load(open(KAT / f"{f}.json"))
        keys |= {raw(v["pk"]): raw(v["blob"]) for v in (d["vectors"] if "vectors" in d else [d] if "pk" in d else d) if len(raw(v["pk"])) == size}
    assert keys and all(expand(pk) == blob for pk, blob in keys.items())
    print(f"{name}: {len(keys)} distinct keys expand correctly")
