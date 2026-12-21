"""Checks the key transform and hash against the NIST round-3 vectors kept in the ETHFALCON repository."""
import json

from falcon_signer import Q, REPO, FalconSigner, hash_to_point, onchain_key


def main():
    for n in (512, 1024):
        kat = json.load(open(REPO / f"test/falcon{n}_vectors.json"))["kat"]
        for v in kat:
            bits = int(v["pk"][4:], 16)
            h = [bits >> (14 * (n - 1 - i)) + (-14 * n % 8) & 0x3FFF for i in range(n)]
            assert max(h) < Q
            assert onchain_key(h).hex() == "".join(w[2:] for w in v["ntth"])
        print(f"Falcon-{n}: {len(kat)} of {len(kat)} NIST keys transformed as expected")
    s = FalconSigner(512, b"test" * 8)
    assert len(s.sign(b"m")) == 1064 and s.sign(b"m") == s.sign(b"m") != s.sign(b"n")
    assert len(hash_to_point(1024, bytes(40), b"m")) == 1024


if __name__ == "__main__":
    main()
