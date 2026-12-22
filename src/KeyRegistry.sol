// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {MLDSA} from "skale/MLDSA.sol";

/// Lets an untrusted party supply the 38,112-byte expansion of an ML-DSA-65 key that a bridge
/// quorum approved by its FIPS 204 hash. Within the window anyone may show that one part is
/// wrong, and only that part is recomputed.
/// Safe if at least one honest party checks each expansion and gets a transaction included in
/// time, on a chain where deployed code cannot change (EIP-6780). It says nothing about whether
/// the FIPS 204 key itself is sound: its owner can always choose one that anybody can forge for.
/// Benchmark code: not audited, not for value.
contract KeyRegistry {
    uint256 constant HALF = 19056;
    uint256 constant POLY = 1056; // a length word and 32 words of eight coefficients
    uint256 constant Q = 8380417;

    struct Entry {
        address submitter;
        uint64 deadline;
        bool closed; // revoked or finalized
        bytes32 codeHash;
    }

    uint256 public immutable bond;
    uint256 public immutable window;
    mapping(bytes32 => Entry) public entries; // by FIPS 204 key hash and code pair, so a wrong claim blocks nobody
    mapping(bytes32 => address[2]) private keys;
    mapping(address => uint256) public owed;
    mapping(bytes32 => uint256) public committedAt; // challenge commitment => block

    event Registered(bytes32 indexed pkHash, address a, address b, bytes publicKey);
    event Revoked(bytes32 indexed pkHash, address a, address b, uint256 part);
    event Finalized(bytes32 indexed pkHash, address a, address b);

    error Invalid();
    error Exists();
    error Closed();
    error PartIsCorrect();
    error TooEarly();
    error NotCommitted();

    constructor(uint256 bond_, uint256 window_) {
        bond = bond_;
        window = window_;
    }

    function idOf(bytes32 pkHash, address a, address b) public pure returns (bytes32) {
        return keccak256(abi.encode(pkHash, a, b));
    }

    /// The finalized expansion of a key, or zero addresses.
    function keyOf(bytes32 pkHash) external view returns (address, address) {
        address[2] storage k = keys[pkHash];
        return (k[0], k[1]);
    }

    function register(bytes calldata pk, address a, address b) external payable {
        if (msg.value != bond || pk.length != 1952 || a.code.length != HALF + 1 || b.code.length != HALF + 1
            || !_startsWithStop(a) || !_startsWithStop(b)) {
            revert Invalid();
        }
        bytes32 pkHash = keccak256(pk);
        Entry storage e = entries[idOf(pkHash, a, b)];
        if (e.deadline != 0) revert Exists();
        e.submitter = msg.sender;
        e.deadline = uint64(block.timestamp + window);
        e.codeHash = _codeHash(a, b);
        emit Registered(pkHash, a, b, pk);
    }

    /// Parts 0-29: A_hat[part / 5][part % 5]. Parts 30-35: NTT(t1 * 2^13). Part 36: tr and all length words.
    function partIsCorrect(address a, address b, bytes calldata pk, uint256 part) public view returns (bool) {
        if (part > 36 || pk.length != 1952) revert Invalid();
        return part == 36 ? _headAndTrOk(a, b, pk) : _polyOk(a, b, pk, part);
    }

    /// A challenger first commits to keccak256(abi.encode(challenger, a, b, keccak256(pk), part, salt)),
    /// then reveals in a later block, so a copied challenge pays nobody but the one who committed.
    function commit(bytes32 commitment) external {
        if (committedAt[commitment] == 0) committedAt[commitment] = block.number;
    }

    /// Pays half the bond to the challenger and burns the rest, so a false claim always costs its author.
    function challenge(address a, address b, bytes calldata pk, uint256 part, bytes32 salt) external {
        bytes32 pkHash = keccak256(pk);
        Entry storage e = entries[idOf(pkHash, a, b)];
        if (e.deadline == 0 || e.closed || block.timestamp > e.deadline) revert Closed();
        uint256 at = committedAt[keccak256(abi.encode(msg.sender, a, b, pkHash, part, salt))];
        if (at == 0 || at >= block.number) revert NotCommitted();
        if (partIsCorrect(a, b, pk, part)) revert PartIsCorrect();
        e.closed = true;
        emit Revoked(pkHash, a, b, part);
        _pay(address(0xdead), bond - bond / 2);
        _pay(msg.sender, bond / 2);
    }

    function finalize(bytes32 pkHash, address a, address b) external {
        Entry storage e = entries[idOf(pkHash, a, b)];
        if (e.deadline == 0 || e.closed) revert Closed();
        if (block.timestamp <= e.deadline) revert TooEarly();
        if (e.codeHash != _codeHash(a, b)) revert Invalid();
        e.closed = true;
        if (keys[pkHash][0] == address(0)) keys[pkHash] = [a, b];
        emit Finalized(pkHash, a, b);
        owed[e.submitter] += bond; // paid on request, so a submitter that refuses money blocks nothing
    }

    function withdraw() external {
        uint256 amount = owed[msg.sender];
        owed[msg.sender] = 0;
        _pay(msg.sender, amount);
    }

    function _pay(address to, uint256 amount) private {
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert Invalid();
    }

    /// Disputes cover only the 38,112 bytes after the first, so the STOP prefix that bridges require
    /// is checked here; otherwise a correct expansion behind runnable code could be finalized first
    /// and leave the key unusable.
    function _startsWithStop(address x) private view returns (bool ok) {
        assembly ("memory-safe") {
            let p := mload(0x40)
            extcodecopy(x, p, 0, 1)
            ok := iszero(byte(0, mload(p)))
        }
    }

    function _codeHash(address a, address b) private view returns (bytes32) {
        return keccak256(abi.encode(a.codehash, b.codehash));
    }

    /// Copies key bytes [from, from + len) out of the two code contracts.
    function _read(address a, address b, uint256 from, uint256 len) private view returns (uint256 p) {
        bytes memory buf = new bytes(len);
        uint256 inA = from >= HALF ? 0 : (from + len <= HALF ? len : HALF - from);
        assembly ("memory-safe") {
            p := add(buf, 32)
            if inA { extcodecopy(a, p, add(from, 1), inA) }
            if lt(inA, len) { extcodecopy(b, add(p, inA), add(sub(add(from, inA), HALF), 1), sub(len, inA)) }
        }
    }

    function _polyOk(address a, address b, bytes memory pk, uint256 part) private view returns (bool ok) {
        uint256 poly;
        if (part < 30) {
            uint256 ks = MLDSA.newKeccakWorkspace();
            uint256 from = part & ~uint256(3);
            uint256 to = from + 4 > 30 ? 30 : from + 4;
            uint256 ones = MLDSA._allocStrided(1);
            uint256 out = MLDSA._allocStrided(4);
            bytes32 rho;
            assembly ("memory-safe") {
                for { let i := 0 } lt(i, 0x2100) { i := add(i, 0x20) } { mstore(add(ones, i), 1) }
                rho := mload(add(pk, 32))
            }
            MLDSA.sampleStreams(ks, rho, ones, 0, out, false, 5, from, to);
            poly = out + (part - from) * 0x2100;
        } else {
            poly = MLDSA._allocWords(256);
            MLDSA.decodeT1(pk, part - 30, poly);
            MLDSA.ntt(poly, MLDSA._ptr(MLDSA._zetas()));
            assembly ("memory-safe") {
                for { let i := 0 } lt(i, 0x2000) { i := add(i, 0x20) } {
                    mstore(add(poly, i), mulmod(mload(add(poly, i)), 8192, Q))
                }
            }
        }
        uint256 stored = _read(a, b, part * POLY + 32, 1024);
        assembly ("memory-safe") {
            ok := 1
            for { let w := 0 } lt(w, 32) { w := add(w, 1) } {
                let packed := 0
                for { let f := 0 } lt(f, 8) { f := add(f, 1) } {
                    packed := or(packed, shl(shl(5, f), mload(add(poly, shl(5, add(shl(3, w), f))))))
                }
                ok := and(ok, eq(packed, mload(add(stored, shl(5, w)))))
            }
        }
    }

    function _headAndTrOk(address a, address b, bytes memory pk) private view returns (bool ok) {
        (bytes32 t0, bytes32 t1) = MLDSA.shake256To64(MLDSA.newKeccakWorkspace(), MLDSA._ptr(pk), 1952);
        uint256 key = _read(a, b, 0, 38112);
        assembly ("memory-safe") {
            let tail := add(key, 38016)
            ok := and(eq(mload(tail), 64), and(eq(mload(add(tail, 32)), t0), eq(mload(add(tail, 64)), t1)))
            for { let i := 0 } lt(i, 36) { i := add(i, 1) } { ok := and(ok, eq(mload(add(key, mul(i, POLY))), 32)) }
        }
    }
}
