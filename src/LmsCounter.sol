// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {BridgeBase} from "./Bridge.sol";
import {LMS} from "lms/LMS.sol";

/// LMS like LmsBridge, but each key records only the next leaf it may use, updated in place.
/// A member must use leaves in increasing order. Reuse is refused as before, but the bridge can no
/// longer show that a key signed two digests at one leaf.
contract LmsCounterBridge is BridgeBase {
    uint256 public immutable sigSize;
    bytes[] public keys;
    mapping(bytes32 => uint256) public nextLeaf;

    error LeafReused();

    constructor(uint256 t, bytes memory committee, uint256 sigSize_) {
        sigSize = sigSize_;
        _setCommittee(committee, t);
    }

    function _install(bytes memory committee) internal override returns (uint256 n) {
        bytes[] memory c = abi.decode(committee, (bytes[]));
        n = c.length;
        delete keys;
        for (uint256 i; i < n; ++i) {
            if (c[i].length != 56) revert BadLength();
            keys.push(c[i]);
        }
    }

    function _check(bytes32 m, bytes calldata who, bytes calldata sigs) internal override returns (uint256 seen) {
        uint256 size = sigSize;
        if (sigs.length != who.length * size) revert BadLength();
        bytes memory message = abi.encodePacked(m);
        uint256 id;
        for (uint256 i; i < who.length; ++i) {
            id = _next(who, i, id);
            bytes calldata s = sigs[i * size:i * size + size];
            bytes memory key = keys[id];
            if (!LMS.verifyLMS(key, message, s)) revert BadSignature();
            bytes32 h = keccak256(key);
            uint256 q = uint32(bytes4(s[0:4]));
            uint256 next = nextLeaf[h];
            if (q >= next) {
                nextLeaf[h] = q + 1;
            } else if (q + 1 != next || approvals[m] & (1 << id) == 0) {
                // the last leaf may sign again only for a digest it was already recorded for, so a
                // signature copied into contribute() ahead of the full quorum does not block it
                revert LeafReused();
            }
            seen |= 1 << id;
        }
    }
}
