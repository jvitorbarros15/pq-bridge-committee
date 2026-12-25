# Post-quantum bridge committees on Ethereum: ML-DSA, Falcon and LMS

Code, contracts and raw results for the paper "Post-Quantum Bridge Committees on Ethereum: Measuring ML-DSA, Falcon and LMS" by João Vitor Barros da Silva. MIT license.

Questions: does a post-quantum bridge quorum fit in one Ethereum transaction under the 2^24 = 16,777,216 gas cap (EIP-7825), what decides it, and what does it take to install the keys safely?

Figures are `gasUsed` from receipts on a local Anvil chain with Osaka rules unless marked Amsterdam or Sepolia; the `testnet*.py` scripts ran six rounds on Sepolia. "Fits" means a chain that enforces the cap accepted the transaction with a 2^24 gas limit.

## Comparison (`schemes.csv`)

| Scheme | NIST category | Gas at k = 21 | Largest k that fits | Replace 31 members | Per message, batch of 256, against ECDSA |
|---|---|---:|---:|---:|---:|
| ECDSA | none | 203,409 | at least 31 | 0.43M | 1 |
| Falcon-512 | 1 | 7,080,082 | at least 31 | 16.0M | 1.33 |
| LMS, W4, height 20 | not in these categories | 7,943,536 | at least 31 | 8.5M | 1.38 |
| ML-DSA-44, keys as code | 2 | 10,664,260 | at least 31 | 152.7M | 1.51 |
| ML-DSA-65, keys as code | 3 | 13,240,675 | 26 | 276.1M | 1.63 |
| Falcon-1024 | 5 | 13,741,617 | 25 | 29.7M | 1.66 |
| ML-DSA-87, keys as code | 5 | 18,541,250, does not fit | 18 | 471.2M | 1.89 |

- ML-DSA-44 and -87 take expanded keys on trust; only the ML-DSA-65 rotation includes the registry.
- With draft precompile prices (`precompile_prices.csv`), 21 signatures cost 0.58M for Falcon-512, 2.04M for ML-DSA-44 and 2.79M for ML-DSA-65.
- The deployed Falcon verifiers accept all 200 official NIST signatures and none with a changed message (`falcon_official.json`).
- The stored key separates the schemes: 21,216, 38,112 or 67,680 bytes for ML-DSA in ZKNOX's format, 1,024 or 2,048 for Falcon, 56 for LMS.
- LMS is stateful. The bridge records the digest accepted at each one-time leaf, as ERC-8443 requires, but leaves out that draft's key freezing, identifier salts and proof of possession.
- LMS test keys have one real leaf under a random path, because 2^20 leaves are slow to build. Falcon keys and samples come from ZKNOX's Python reference, so they are less independent than the OpenSSL signatures used for ML-DSA.
- `Lms.sol` is compiled with 200 optimizer runs, SKALE's own setting, because the library does not compile with 1,000,000. LMS with W2 costs 8.39M at k = 21.
- Median mainnet base fee over the last year, one block a day: 0.114 gwei; 95th percentile 1.02 gwei (`base_fees.csv`).

## ML-DSA-65 quorum cost

| Check | Largest k that fits | Gas at k = 21 |
|---|---:|---:|
| ECDSA (`ecrecover`) | at least 31 (all tried) | 203,409 |
| ZKNOX verifier, expanded key stored as contract code | 26 | 13,240,675 |
| ZKNOX verifier, expanded key in calldata | 12 | does not fit |
| SKALE verifier, expanded key stored as contract code | 4 | does not fit |
| Priced as a precompile, 9,000 or 17,000 gas (EIP-8355 and EIP-8051 drafts) | at least 31 (all tried) | 2,786,920 |

- A 21-of-31 quorum fits, at 65 times the ECDSA cost. Over 20 random signer subsets and 5 roots, k = 21 and k = 26 always fit.
- Keys in calldata are priced by the EIP-7623 floor at every k tried. So is the precompile quorum: signature bytes alone keep it at 13.7 times ECDSA. The precompile rows use a stand-in contract that burns the draft price and verifies nothing.
- The two verifiers do different work and are not ranked here. SKALE derives the expanded key on chain and was built with 200 optimizer runs; ZKNOX takes the key as given and was built with 1,000,000.
- Batching spreads the quorum. Per message, ML-DSA-65 costs 48 times ECDSA for a batch of 1, 10.2 for 16, 1.63 for 256 and 1.16 for 1,024 (`per_message_21_of_31.csv`).
- Splitting 21 signatures over 2 transactions adds under 1%.

## Key binding

ZKNOX's verifier trusts the expanded key it is given and says the caller must bind it. If a bridge skips that step, the quorum can be meaningless: under an all-zero expanded key, `measure.py` forges a signature with no secret and the bridge accepts it (`forgery.json`). SKALE's source warns of the same risk and expands keys on chain.

`src/KeyRegistry.sol` lets the quorum approve standard 1,952-byte FIPS 204 keys by hash while any untrusted party supplies the expansion. The supplier posts a bond. During a window, anyone can name one of 37 parts as wrong, and the contract recomputes only that part. The bridge resolves each approved key hash to its finalized expansion.

| Per signer | Gas |
|---|---:|
| Expanded key storage (ZKNOX format) | 8,223,831 |
| Register and finalize, on top of storage | 211,887 |
| Commit to a challenge | 44,207 |
| Challenge: one polynomial of A | 562,138 to 618,512 |
| Challenge: one polynomial of t1 | 247,136 |
| Challenge: tr and layout | 1,208,345 |
| Full on-chain expansion including storage (SKALE format) | 13,961,706 |

Finalizing credits the bond, which the supplier withdraws. Under Amsterdam rules (`bind.py amsterdam`), register and finalize costs 576,774. Registration also requires both code contracts to start with STOP, since disputes cover only the bytes after it. A challenger first commits to a hash of its address, the challenge arguments and a salt, and reveals in a later block, so a copied challenge from another address is refused. The sixth Sepolia round runs this registry; the earlier rounds ran it before commit-reveal was added.

Tests: `bind.py` runs 21 checks under each rule set, including a full 21-of-31 rotation through the registry with the real verifier. `fuzz.py` found no false alarm in 5,550 parts of 150 random keys, and all 3,000 random bit flips were caught in the right part and in no other part tried.

What it does not do:

- It needs at least one honest party that recomputes each expansion and gets a challenge included before the window closes. Half the bond is burned, so the author of a false claim always loses something, Commit-reveal stops blind copying of a pending challenge, but a searcher that checks expansions itself, or commits to every part in advance, can still take the challenger's half.
- The window (one day in the tests) delays every rotation. Emergency replacement needs standby keys registered in advance.
- It assumes deployed code cannot change, which holds where EIP-6780 is active.
- It does not judge the FIPS 204 key. An owner can choose a well-formed key with t1 = 0, for which anyone can sign; `bind.py` demonstrates it. This is equivalent to publishing a secret key.

The pattern, pointing at one failing step that the chain then rechecks, comes from work on naysayer proofs, applied to post-quantum signatures by poqeth (ASIACCS 2025). Here it is applied to expanded keys.

## Rotation

Replacing all 31 seats costs 13.24M gas to approve, 1.31M to install through the registry, 6.6M to register and finalize, and 254.9M to store the new expanded keys. The ECDSA equivalent is 0.20M and 0.23M.

## Sensitivity

- **Verifier version** (`commits.py`, `verifier_versions.csv`): with keys as code, 21 signatures cost 33.9M gas on ZKNOX's commit of 20 October 2026, 24.7M on 8 December and 13.5M on 19 December. The largest quorum under the cap goes from 10 to 14 to 26.
- **Next upgrade** (`next_fork.py`, `next_fork.csv`): under Anvil's Amsterdam rules, storing one expanded key rises from 8.22M to 59.23M gas (EIP-8037), and each signature with its key in calldata from 1.34M to 2.65M (EIP-7976). The 21-signature quorum with keys as code stays at 13.35M, and one priced as a precompile rises from 2.79M to 4.48M.
- ZKNOX compared stored and calldata keys before us, estimated the same 59.2M, and removed stored keys in commit 6a1b37a.

## Method

- `src/Bridge.sol`: one bridge per verification path with a common digest (chain id, contract, epoch, root), signer order, replay protection, rotation and Merkle execution.
- `mldsa65.py`: keys and deterministic signatures from OpenSSL 3.5.3, and the expanded key. `test_mldsa65.py` checks the expansion against the distinct keys in ZKNOX's vectors: 1 for ML-DSA-44, 26 for ML-DSA-65 and 26 for ML-DSA-87.
- `signing_time.py`: time to sign one digest with ECDSA and ML-DSA in OpenSSL (`signing_time.csv`).
- `testnet.py`: the quorums and one registry dispute as real Sepolia transactions, with committees of 21. `rehearse` runs them on a local fork; `send` publishes them. The wallet key and transaction logs stay in `C:/dev/qlink-tools/testnet`. Published on 21 December 2026 from `0x48C9B7E79F919600235f30905256E3accC3a32a4`: 129 transactions, each with the gas of the rehearsal (`testnet.csv` has the hashes).
- `testnet_extra.py`: a second Sepolia round of 68 transactions from the same wallet: a 21-of-31 Falcon-512 committee approves a rotation to 31 new keys, the new committee approves a batch of 256 messages, two are executed, and 7 checks pass (`testnet_extra.csv`).
- `dual.py`, `src/Dual.sol`: a gate that accepts a root only when a Falcon-512 quorum and an LMS quorum both accepted it. Thresholds 21 of 31 and 11 of 21 per family (the contracts are the same whether one member holds both keys or each family has its own members), under current and upcoming rules, with 62 checks (`dual.csv`). Messages name the gate as destination and only the gate executes them. The bridges behind the gate (`src/GatedFalcon.sol`, `src/StrictLms.sol`) take a new committee only from the gate, and the gate rotates both halves only when both quorums approved; it also skips a half that is already accepted. The hybrid committee is rotated to 31 new members in the test. `testnet_dual.py` ran both forms on Sepolia in 8 transactions (`testnet_dual.csv`) with the earlier gate of commit 9fa1b0e in the public repository, which had neither the joint rotation nor the skip; the hybrid quorum used 16,957,093 gas in one transaction.
- `lms_stall.py`: on the first version of the gate, whose hash-based half (`src/GatedLms.sol`) takes signatures from anyone, spends LMS leaves that a pending quorum uses, as one corrupt member and as an attacker who broke LMS (simulated by signing with the members' own keys), with 20 checks (`lms_stall.csv`). The first costs the submitter one reverted transaction; the second stalls the gate for as long as it is repeated, and no root is accepted without the lattice quorum.
- `lms_strict.py`, `src/StrictLms.sol`: the hash-based half takes signatures only from the gate, which asks for the lattice quorum first. Repeats those attacks and stronger ones with 36 checks (`lms_strict.csv`, `lms_strict_checks.csv`): a forger of LMS spends no leaf without a root the lattice quorum approved, and doing so gets that root accepted. While new approved roots keep arriving the forger can make one pending root revert again and again; with one approved root open at a time it cannot. The change adds 45 gas to the 21 + 21 quorum. The Sepolia rounds ran the earlier version.
- `gate_batch.py`: executes all 256 messages of a batch through the hybrid gate (`gate_execute.csv`), derives its cost per message (`gate_amortization.csv`), and checks that the cap counts execution only under the upcoming rules: with a 60M gas limit, 21 + 21 signatures pass at 17.0M in total and 31 + 31 are refused (`gate_cap.csv`).
- `turning.py`: how often a committee must be replaced for rotation to be the largest part, or most, of the cost per message (`turning.csv`).
- `bridges.py`: reads one year of Ethereum logs of the Axelar gateway, Injective's Peggy contract and Wormhole, and counts committee changes, keys never seen before and deliveries (`bridge_rotations.csv`, `bridge_activity.csv`). `quorums.py` reads from the calldata of sampled deliveries how many signatures each bridge checks (`bridge_quorums.csv`). `workload.py` applies the measured costs to all this (`bridge_workload.csv`), with the bridges' own quorums and with ours of 21.
- `tokens.py`: executes a 256-message batch that releases real tokens through `src/TokenBridge.sol`, with the mainnet code of USDC and WETH copied to a local chain (`tokens_mainnet.json`, `execute_token.csv`), and repeats the cost per message (`amortization_token.csv`).
- `rollup.py`: passes a committee built locally to a public Base node as a state override of `eth_estimateGas`, so the node runs each quorum, and once more with an altered signature (`rollup_quorum.csv`); reads base and data fees about once a day for a year (`rollup_fees.csv`, `rollup_data_fee.csv`, `rollup_summary.csv`). `python rollup.py cap` submits 16 to 21 ML-DSA-87 signatures: 18 pass and 19 are refused, next to the node's own message about the 2^24 cap (`rollup_cap.csv`). Nothing is published on Base.
- `testnet_mldsa.py`: a fourth Sepolia round of 210 transactions: 62 ML-DSA-65 keys approved by hash, of which 61 were registered and finalized here (82 halves of 41 new keys; the other expansions came from the first round), a 21-of-31 committee rotating to 31 new keys, a batch of 256 and two executions, 8 checks (`testnet_mldsa.csv`).
- `batch_full.py`: executes all 256 messages of a batch under current and upcoming rules (`execute_full.csv`). `amortize.py`: gas per executed message with rotation spread over batches (`amortization.csv`). `partial.py`: the same when only 1, 3 or 10 of the 31 members are replaced (`partial_rotation.csv`).
- `variance.py`: quorum gas over 10 random roots per scheme (`variance.csv`), a call trace of one quorum per scheme split into calldata, external calls and bridge code (`breakdown.csv`), and 21 ML-DSA-87 signatures as 11 + 10 through `contribute` (`contribute.csv`), with 6 checks. `trace_mldsa65.py` adds the ML-DSA-65 row to `breakdown.csv`.
- `lms_counter.py`, `src/LmsCounter.sol`: an LMS bridge that keeps one leaf counter per key instead of a digest per leaf, against the digest version on the same roots (`lms_counter.csv`), with 8 checks.
- `grind.py`: worst-case quorum gas when signers choose their randomness: every Falcon signature uses the dearest of 2^14 salts and every LMS signature the dearest of 2^16 randomizers (`grind.csv`). Falcon-1024 at 25 signatures fits by about 21k gas at this search effort; a longer search would likely cross the cap.
- `lms_runs.py`: the LMS quorum at 200 and 1,000 optimizer runs (`lms_runs.csv`). SKALE's library does not compile at 5,000 runs or more; at 1,000 a 21-signature quorum costs 1.1% less.
- `testnet_final.py`: a fifth Sepolia round on the final bridges and gate, reusing the verifiers and key contracts of earlier rounds: quorums of 21 for five schemes, 62 ML-DSA-65 keys through the registry before commit-reveal, with one dispute, a registry-backed rotation and batch, and the hybrid gate's joint rotation, 21 + 21 batch and execution (`testnet_final.csv`).
- `testnet_registry.py`: a sixth Sepolia round on the registry with commit-reveal disputes: a wrong claim disputed by commit and reveal, a reveal from another address refused, and the true claim finalized (`testnet_registry.csv`).
- `rotation_limit.py`: the least gas limit for the hybrid gate's joint rotation, found by bisection under both sets of rules, and the Sepolia attempt that ran out of gas repeated locally (`rotation_limit.csv`). Under Amsterdam the rotation needs a limit 18.7% above its receipt.
- `Falcon.sol`, `Lms.sol`, `MlDsa.sol`, `falcon_signer.py`, `alternatives.py`: the other schemes, with 98 negative tests (first run about a minute, then keys are cached). `test_falcon_signer.py` checks the key transform against 200 NIST round-3 keys. `summary.py` derives `schemes.csv` from the other CSVs, and `fees.py` samples base fees from a public node.
- `measure.py`, `bind.py` and `fuzz.py` (about 15 s each): the ML-DSA-65 results. 58 negative tests are listed in `negative_tests.csv`. They show that specific misuse fails; they are not a security proof.

## Setup

The scripts look for their tools under `tools/` in this folder:

- `tools/foundry`: Foundry v1.11.0 (`forge`, `anvil`, `cast`).
- `tools/src`: the four verifiers. `vendor/verifiers.tar.gz` holds them at the pinned commits, with their submodules: ZKNoxHQ/ETHDILITHIUM `mldsa-verity` at 742604e (`zknox`), ZKNoxHQ/ETHFALCON `exp/pq-verifier-gas` at 78e591f (`falcon8`), skalenetwork/mldsa-solidity at 088fee2 (`skale`) and skalenetwork/lms-solidity at a83e0d6 (`lms`). All are MIT-licensed; their licenses are inside. Unpack with `mkdir -p tools && tar -xzf vendor/verifiers.tar.gz -C tools`. SHA-256 of the archive: `66ea9c0867019fc644549d8fadfd7dac8bd59ded9343e28ebb6c9bbafe3cc81a`.
- `tools/build`: build outputs, created by `forge build`.

Build each verifier with `forge build --offline src` in its folder, then run `forge build` here. Rebuilt from the archive, the four verifiers are byte-identical to the ones we measured; our own contracts differ only in the 32-byte metadata hash at the end of the bytecode, because the remapped paths changed, which leaves execution gas unchanged. `commits.py` also needs ZKNOX's earlier commits, checked out as `tools/src/zk-<commit>`. The Sepolia scripts keep the wallet and logs outside the repository, in `PQ_TESTNET` (default `C:/dev/qlink-tools/testnet`).

## Limits

- Everything here is unaudited research code, and ZKNOX's branch changes daily. Results hold for the pinned commits.
- `measure.py` deploys its bridge without the registry. The registry is used only at installation, so quorum cost does not change.
- `execute` credits a balance in place of a real token transfer.
- On Sepolia, batches and rotation ran for Falcon-512, ML-DSA-65 and the hybrid gate, with committees of 31 for Falcon-512 and ML-DSA-65; the other schemes ran single quorums of 21, all through one public node.

## Security notes

- Bridges accept a key contract only if its first byte is STOP (0x00). Under EIP-6780 a contract destroyed in the transaction that created it can later be deployed again at the same address with other code; code that cannot run cannot destroy itself. The contracts of the first four Sepolia rounds predate this check; rounds 5 and 6 use the final ones.
- Every committee key here, including those behind the Sepolia contracts, comes from a public seed. Those contracts demonstrate cost only and hold nothing.

## Prior work

- https://github.com/proofofian/pq-quorum-gas measured ECDSA and Falcon quorums under the same cap and projected ML-DSA-65.
- ERC-8443 (draft) defines a bridge committee signing batch Merkle roots with LMS. The digest and batch structure here follow the same pattern.
