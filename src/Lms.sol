// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {BridgeBase} from "./Bridge.sol";
import {LMS} from "lms/LMS.sol";

/// LMS (RFC 8554) through SKALE's library. As in the ERC-8443 draft, the digest accepted at
/// each one-time leaf is recorded; a second digest at that leaf is refused. The draft's key
/// freezing, identifier salts and proof of possession are left out.
contract LmsBridge is BridgeBase {
    uint256 public immutable sigSize;
    bytes[] public keys;
    mapping(bytes32 => mapping(uint256 => bytes32)) public leafDigest;

    error LeafReused();

    constructor(uint256 t, bytes memory committee, uint256 sigSize_) {
        sigSize = sigSize_;
        _setCommittee(committee, t);
    }

    function _install(bytes memory committee) internal virtual override returns (uint256 n) {
        bytes[] memory c = abi.decode(committee, (bytes[]));
        n = c.length;
        delete keys;
        for (uint256 i; i < n; ++i) {
            if (c[i].length != 56) revert BadLength();
            keys.push(c[i]);
        }
    }

    function _check(bytes32 m, bytes calldata who, bytes calldata sigs) internal virtual override returns (uint256 seen) {
        uint256 size = sigSize;
        if (sigs.length != who.length * size) revert BadLength();
        bytes memory message = abi.encodePacked(m);
        uint256 id;
        for (uint256 i; i < who.length; ++i) {
            id = _next(who, i, id);
            bytes calldata s = sigs[i * size:i * size + size];
            bytes memory key = keys[id];
            if (!LMS.verifyLMS(key, message, s)) revert BadSignature();
            mapping(uint256 => bytes32) storage used = leafDigest[keccak256(key)];
            uint256 q = uint32(bytes4(s[0:4]));
            bytes32 before = used[q];
            if (before == 0) used[q] = m;
            else if (before != m) revert LeafReused();
            seen |= 1 << id;
        }
    }
}
