// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {BridgeBase} from "./Bridge.sol";

/// Falcon-512 or Falcon-1024 through ZKNOX's eight-lane verifiers.
contract FalconBridge is BridgeBase {
    bytes4 constant VERIFY = bytes4(keccak256("verify(bytes,bytes,uint256[],uint256[])"));

    address public immutable verifier;
    uint256 public immutable size; // bytes in a packed polynomial: 1,024 or 2,048
    address[] public keyCode;

    constructor(uint256 t, bytes memory committee, address v, uint256 size_) {
        verifier = v;
        size = size_;
        _setCommittee(committee, t);
    }

    /// The committee is a list of packed-key hashes and the contracts that hold those keys, so signers
    /// approve keys and not addresses. A packed key is an invertible transform of the standard one, so
    /// every canonical value is some Falcon key. Only the range of its 16-bit fields needs checking.
    function _install(bytes memory committee) internal virtual override returns (uint256) {
        (bytes32[] memory h, address[] memory c) = abi.decode(committee, (bytes32[], address[]));
        if (h.length != c.length) revert BadLength();
        uint256 n = size;
        bytes memory k = new bytes(n);
        for (uint256 i; i < c.length; ++i) {
            address a = c[i];
            if (a.code.length != n + 1) revert BadLength();
            _halts(a);
            uint256 bad;
            assembly ("memory-safe") {
                extcodecopy(a, add(k, 32), 1, n)
                let ones := div(not(0), 0xffff)
                for { let p := add(k, 32) } lt(p, add(add(k, 32), n)) { p := add(p, 32) } {
                    let w := mload(p)
                    // bit 15 of a field is set if it is 2^15 or more, or, once masked, q or more
                    bad := or(bad, or(w, add(and(w, mul(ones, 0x7fff)), mul(ones, 20479))))
                }
                bad := and(bad, mul(ones, 0x8000))
            }
            if (bad != 0 || keccak256(k) != h[i]) revert BadKey();
        }
        keyCode = c;
        return c.length;
    }

    /// Each signature is a 40-byte salt and the packed polynomial s2.
    function _check(bytes32 m, bytes calldata who, bytes calldata sigs) internal view override returns (uint256 seen) {
        uint256 n = size;
        if (sigs.length != who.length * (n + 40)) revert BadLength();
        address v = verifier;
        bytes4 sel = VERIFY;
        uint256 p;
        assembly ("memory-safe") {
            p := mload(0x40)
            mstore(0x40, add(p, add(384, mul(2, n))))
            mstore(p, sel)
            mstore(add(p, 4), 128)
            mstore(add(p, 36), 192)
            mstore(add(p, 68), 288)
            mstore(add(p, 100), add(320, n))
            mstore(add(p, 132), 32)
            mstore(add(p, 164), m)
            mstore(add(p, 196), 40)
            mstore(add(p, 260), 0)
            mstore(add(p, 292), shr(5, n))
            mstore(add(add(p, 324), n), shr(5, n))
        }
        uint256 id;
        for (uint256 i; i < who.length; ++i) {
            id = _next(who, i, id);
            address a = keyCode[id];
            bool ok;
            assembly ("memory-safe") {
                let s := add(sigs.offset, mul(i, add(n, 40)))
                calldatacopy(add(p, 228), s, 40)
                calldatacopy(add(p, 324), add(s, 40), n)
                extcodecopy(a, add(add(p, 356), n), 1, n)
                ok := staticcall(gas(), v, p, add(356, mul(2, n)), 0, 32)
                ok := and(and(ok, gt(returndatasize(), 31)), eq(mload(0), 1))
            }
            if (!ok) revert BadSignature();
            seen |= 1 << id;
        }
    }
}
