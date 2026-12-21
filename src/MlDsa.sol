// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {BridgeBase} from "./Bridge.sol";

/// ML-DSA at any level through ZKNOX's verifiers, with each expanded key split evenly over
/// `parts` code contracts. Expansions are taken on trust: benchmark only, see KeyRegistry.sol.
contract MlDsaBridge is BridgeBase {
    bytes4 constant VERIFY = bytes4(keccak256("verify(bytes,bytes32,bytes)"));

    address public immutable verifier;
    uint256 public immutable keySize;
    uint256 public immutable sigSize;
    uint256 public immutable parts;
    address[] public keyCode;

    constructor(uint256 t, bytes memory committee, address v, uint256 keySize_, uint256 sigSize_, uint256 parts_) {
        verifier = v;
        keySize = keySize_;
        sigSize = sigSize_;
        parts = parts_;
        _setCommittee(committee, t);
    }

    function _install(bytes memory committee) internal override returns (uint256) {
        address[] memory c = abi.decode(committee, (address[]));
        if (c.length % parts != 0) revert BadLength();
        for (uint256 i; i < c.length; ++i) {
            if (c[i].code.length != keySize / parts + 1) revert BadLength();
            _halts(c[i]);
        }
        keyCode = c;
        return c.length / parts;
    }

    function _check(bytes32 m, bytes calldata who, bytes calldata sigs) internal view override returns (uint256 seen) {
        (uint256 key, uint256 sig, uint256 n, address v) = (keySize, sigSize, parts, verifier);
        if (sigs.length != who.length * sig) revert BadLength();
        bytes4 sel = VERIFY;
        uint256 padded = (sig + 31) & ~uint256(31);
        uint256 p;
        assembly ("memory-safe") {
            p := mload(0x40)
            mstore(0x40, add(p, and(add(add(key, padded), 195), not(31))))
            mstore(p, sel)
            mstore(add(p, 4), 0x60)
            mstore(add(p, 36), m)
            mstore(add(p, 68), add(key, 128))
            mstore(add(p, 100), key)
            mstore(add(add(p, 132), key), sig)
            mstore(add(add(p, 132), add(key, padded)), 0)
        }
        uint256 id;
        for (uint256 i; i < who.length; ++i) {
            id = _next(who, i, id);
            for (uint256 j; j < n; ++j) {
                address a = keyCode[id * n + j];
                uint256 size = key / n;
                assembly ("memory-safe") {
                    extcodecopy(a, add(add(p, 132), mul(j, size)), 1, size)
                }
            }
            bool ok;
            assembly ("memory-safe") {
                calldatacopy(add(add(p, 164), key), add(sigs.offset, mul(i, sig)), sig)
                ok := staticcall(gas(), v, p, add(add(key, padded), 164), 0, 32)
                ok := and(and(ok, gt(returndatasize(), 31)), eq(shr(224, mload(0)), shr(224, sel)))
            }
            if (!ok) revert BadSignature();
            seen |= 1 << id;
        }
    }
}

/// Prices a quorum for a precompile that reads a standard key and signature of any size.
/// The target always answers yes, so this contract measures cost and nothing else.
contract PricedBridge is BridgeBase {
    address public immutable target;
    uint256 public immutable keySize;
    uint256 public immutable sigSize;
    address[] public keyCode;

    constructor(uint256 t, bytes memory committee, address target_, uint256 keySize_, uint256 sigSize_) {
        target = target_;
        keySize = keySize_;
        sigSize = sigSize_;
        _setCommittee(committee, t);
    }

    function _install(bytes memory committee) internal override returns (uint256) {
        keyCode = abi.decode(committee, (address[]));
        return keyCode.length;
    }

    function _check(bytes32 m, bytes calldata who, bytes calldata sigs) internal view override returns (uint256 seen) {
        (uint256 key, uint256 sig, address v) = (keySize, sigSize, target);
        if (sigs.length != who.length * sig) revert BadLength();
        uint256 id;
        for (uint256 i; i < who.length; ++i) {
            id = _next(who, i, id);
            address a = keyCode[id];
            bool ok;
            assembly ("memory-safe") {
                let p := mload(0x40)
                extcodecopy(a, p, 1, key)
                calldatacopy(add(p, key), add(sigs.offset, mul(i, sig)), sig)
                mstore(add(p, add(key, sig)), m)
                ok := staticcall(gas(), v, p, add(add(key, sig), 32), 0, 32)
                ok := and(ok, eq(mload(0), 1))
            }
            if (!ok) revert BadSignature();
            seen |= 1 << id;
        }
    }
}
