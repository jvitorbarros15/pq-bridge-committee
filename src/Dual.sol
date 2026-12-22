// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

interface IQuorum {
    function submit(bytes32 root, bytes calldata who, bytes calldata sigs) external;
    function accepted(bytes32 root) external view returns (bool);
    function epoch() external view returns (uint256);
    function rotateByGate(bytes calldata committee, uint256 threshold_) external;
    function gate() external view returns (address);
}

/// A root counts only when a lattice quorum and a hash-based quorum both accepted it. With the same
/// members behind both bridges every member signs twice (hybrid); with disjoint members each family
/// has its own committee and threshold (split). Rotation of either half also needs both quorums.
/// Messages name the gate as their destination, so only the gate executes them: each half bridge
/// refuses a message addressed to another contract. The half bridges hold no value.
contract DualQuorum {
    bytes32 constant ROTATION = keccak256("QLinkBench.DualRotation.v1");

    struct Message {
        uint256 srcChain;
        uint256 nonce;
        uint256 dstChain;
        address dstBridge;
        address token;
        address to;
        uint256 amount;
    }

    IQuorum public immutable lattice;
    IQuorum public immutable hashBased;
    mapping(bytes32 => bool) public consumed;
    mapping(address => mapping(address => uint256)) public credited; // stands in for a mint or release

    event MessageExecuted(bytes32 indexed leaf);

    error NotApproved();
    error BadGate();
    error BadProof();
    error Replay();
    error WrongDestination();

    constructor(IQuorum lattice_, IQuorum hashBased_) {
        if (lattice_ == hashBased_ || lattice_.gate() != address(this) || hashBased_.gate() != address(this)) {
            revert BadGate();
        }
        lattice = lattice_;
        hashBased = hashBased_;
    }

    /// Executes one message of a root that both quorums accepted, as BridgeBase.execute does for one.
    function execute(bytes32 root, Message calldata message, bytes32[] calldata proof) external {
        if (!accepted(root)) revert BadProof();
        if (message.dstChain != block.chainid || message.dstBridge != address(this)) revert WrongDestination();
        bytes32 leaf = keccak256(bytes.concat(keccak256(abi.encode(message))));
        if (consumed[leaf]) revert Replay();
        bytes32 h = leaf;
        for (uint256 i; i < proof.length; ++i) {
            bytes32 p = proof[i];
            h = h < p ? keccak256(abi.encode(h, p)) : keccak256(abi.encode(p, h));
        }
        if (h != root) revert BadProof();
        consumed[leaf] = true;
        credited[message.token][message.to] += message.amount;
        emit MessageExecuted(leaf);
    }

    /// A half that is already accepted, for instance because someone copied it out of a pending
    /// transaction and sent it alone, is skipped instead of making the whole call revert.
    function submit(bytes32 root, bytes calldata whoL, bytes calldata sigsL, bytes calldata whoH, bytes calldata sigsH)
        external
    {
        if (!lattice.accepted(root)) lattice.submit(root, whoL, sigsL);
        if (!hashBased.accepted(root)) hashBased.submit(root, whoH, sigsH);
    }

    function accepted(bytes32 root) public view returns (bool) {
        return lattice.accepted(root) && hashBased.accepted(root);
    }

    function rotationRoot(bytes calldata committeeL, uint256 thresholdL, bytes calldata committeeH, uint256 thresholdH)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                ROTATION,
                address(this),
                lattice.epoch(),
                hashBased.epoch(),
                thresholdL,
                keccak256(committeeL),
                thresholdH,
                keccak256(committeeH)
            )
        );
    }

    /// Both quorums approve both new halves, so whoever breaks one family cannot replace its half
    /// with keys nobody honest holds and halt the gate.
    function rotate(bytes calldata committeeL, uint256 thresholdL, bytes calldata committeeH, uint256 thresholdH)
        external
    {
        if (!accepted(rotationRoot(committeeL, thresholdL, committeeH, thresholdH))) revert NotApproved();
        lattice.rotateByGate(committeeL, thresholdL);
        hashBased.rotateByGate(committeeH, thresholdH);
    }
}
