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

    /// Installs a committee only in the constructor or for the gate, which closes the bridge's own
    /// rotate (one family's quorum alone could approve it) and any later path to _setCommittee.
    function _install(bytes memory committee) internal override returns (uint256 n) {
        if (address(this).code.length != 0 && msg.sender != gate) revert NotApproved();
        return super._install(committee);
    }
}
