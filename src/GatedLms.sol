// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {LmsBridge} from "./Lms.sol";

/// An LMS bridge behind a DualQuorum: only the gate rotates its committee.
contract GatedLmsBridge is LmsBridge {
    address public immutable gate;

    constructor(address gate_, uint256 t, bytes memory committee, uint256 sigSize_)
        LmsBridge(t, committee, sigSize_)
    {
        gate = gate_;
    }

    function rotateByGate(bytes calldata committee, uint256 threshold_) external {
        if (msg.sender != gate) revert NotApproved();
        _setCommittee(committee, threshold_);
        emit CommitteeRotated(++epoch);
    }

    /// Closes the bridge's own rotate, which one family's quorum alone could approve.
    function _install(bytes memory committee) internal override returns (uint256 n) {
        if (msg.sig == this.rotate.selector) revert NotApproved();
        return super._install(committee);
    }
}
