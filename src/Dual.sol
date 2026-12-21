// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface IQuorum {
    function submit(bytes32 root, bytes calldata who, bytes calldata sigs) external;
    function accepted(bytes32 root) external view returns (bool);
}

/// A root counts only when a lattice quorum and a hash-based quorum both accepted it. With the same
/// members behind both bridges every member signs twice (hybrid); with disjoint members each family
/// has its own committee and threshold (split). Each half can also be submitted on its own.
contract DualQuorum {
    IQuorum public immutable lattice;
    IQuorum public immutable hashBased;

    constructor(IQuorum lattice_, IQuorum hashBased_) {
        lattice = lattice_;
        hashBased = hashBased_;
    }

    function submit(bytes32 root, bytes calldata whoL, bytes calldata sigsL, bytes calldata whoH, bytes calldata sigsH)
        external
    {
        lattice.submit(root, whoL, sigsL);
        hashBased.submit(root, whoH, sigsH);
    }

    function accepted(bytes32 root) external view returns (bool) {
        return lattice.accepted(root) && hashBased.accepted(root);
    }
}
