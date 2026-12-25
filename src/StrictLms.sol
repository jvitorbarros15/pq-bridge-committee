// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {GatedLmsBridge} from "./GatedLms.sol";

/// A gated LMS bridge that spends leaves only for the gate, which submits a root here only once the
/// lattice quorum has accepted it. GatedLmsBridge takes signatures from anyone, so whoever can forge
/// LMS, or one corrupt member, can spend a leaf that a pending quorum uses (lms_stall.py).
contract StrictLmsBridge is GatedLmsBridge {
    constructor(address gate_, uint256 t, bytes memory committee, uint256 sigSize_)
        GatedLmsBridge(gate_, t, committee, sigSize_)
    {}

    function _check(bytes32 m, bytes calldata who, bytes calldata sigs) internal override returns (uint256) {
        if (msg.sender != gate) revert NotApproved();
        return super._check(m, who, sigs);
    }
}
