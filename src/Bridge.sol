// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// Benchmark contracts for a k-of-n bridge attestation. Not audited, not for value.
abstract contract BridgeBase {
    bytes32 constant DOMAIN = keccak256("QLinkBench.Attestation.v1");
    bytes32 constant ROTATION = keccak256("QLinkBench.Rotation.v1");

    struct Message {
        uint256 srcChain;
        uint256 nonce;
        uint256 dstChain;
        address dstBridge;
        address token;
        address to;
        uint256 amount;
    }

    uint256 public threshold; // slot 0, rewritten by the benchmark between snapshots
    uint256 public signerCount;
    uint256 public epoch;
    mapping(bytes32 => bool) public accepted;
    mapping(bytes32 => uint256) public approvals;
    mapping(bytes32 => bool) public consumed;
    mapping(address => mapping(address => uint256)) public credited; // stands in for a mint or release

    event RootAccepted(bytes32 indexed root);
    event MessageExecuted(bytes32 indexed leaf);
    event CommitteeRotated(uint256 indexed epoch);

    error BadSigner();
    error BadSignature();
    error BadLength();
    error BelowThreshold();
    error Replay();
    error BadProof();
    error BadThreshold();
    error WrongDestination();
    error NotApproved();
    error BadKey();

    /// Installs an encoded committee and returns its size.
    function _install(bytes memory committee) internal virtual returns (uint256);

    function _setCommittee(bytes memory committee, uint256 threshold_) internal {
        uint256 n = _install(committee);
        if (threshold_ == 0 || threshold_ > n || n > 256) revert BadThreshold();
        signerCount = n;
        threshold = threshold_;
    }

    /// The value a quorum of the current epoch signs, like any root, to approve the next committee.
    function rotationRoot(bytes calldata committee, uint256 threshold_) public view returns (bytes32) {
        return keccak256(abi.encode(ROTATION, epoch, threshold_, keccak256(committee)));
    }

    function rotate(bytes calldata committee, uint256 threshold_) external {
        if (!accepted[rotationRoot(committee, threshold_)]) revert NotApproved();
        _setCommittee(committee, threshold_);
        emit CommitteeRotated(++epoch);
    }

    /// A key contract must begin with STOP. Code that cannot run cannot self-destruct in the
    /// transaction that creates it, which EIP-6780 still allows, so its key cannot be swapped later.
    function _halts(address a) internal view {
        uint256 first;
        assembly ("memory-safe") {
            extcodecopy(a, 0, 0, 1)
            first := byte(0, mload(0))
        }
        if (first != 0) revert BadKey();
    }

    function digest(bytes32 root) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(this), epoch, root));
    }

    function _accept(bytes32 root) internal {
        if (accepted[root]) revert Replay();
        accepted[root] = true;
        emit RootAccepted(root);
    }

    /// Checks strictly increasing signer indices, so nobody is counted twice.
    function _next(bytes calldata who, uint256 i, uint256 last) internal view returns (uint256 id) {
        id = uint8(who[i]);
        if (id >= signerCount || (i != 0 && id <= last)) revert BadSigner();
    }

    /// Verifies all signatures and returns the bitmap of their signers.
    function _check(bytes32 m, bytes calldata who, bytes calldata sigs) internal virtual returns (uint256);

    /// Whole quorum in one transaction.
    function submit(bytes32 root, bytes calldata who, bytes calldata sigs) external {
        if (who.length < threshold) revert BelowThreshold();
        _check(digest(root), who, sigs);
        _accept(root);
    }

    /// Part of a quorum; the root is accepted once enough distinct signers are recorded.
    function contribute(bytes32 root, bytes calldata who, bytes calldata sigs) external {
        if (accepted[root]) revert Replay();
        bytes32 m = digest(root);
        uint256 all = approvals[m] | _check(m, who, sigs);
        approvals[m] = all;
        uint256 count;
        for (uint256 b = all; b != 0; b &= b - 1) ++count;
        if (count >= threshold) _accept(root);
    }

    /// Executes one message of an accepted batch.
    function execute(bytes32 root, Message calldata message, bytes32[] calldata proof) external {
        if (!accepted[root]) revert BadProof();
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
}

contract EcdsaBridge is BridgeBase {
    address[] public signers;

    constructor(uint256 t, bytes memory committee) {
        _setCommittee(committee, t);
    }

    function _install(bytes memory committee) internal override returns (uint256) {
        signers = abi.decode(committee, (address[]));
        return signers.length;
    }

    function _check(bytes32 m, bytes calldata who, bytes calldata sigs) internal view override returns (uint256 seen) {
        if (sigs.length != who.length * 65) revert BadLength();
        uint256 id;
        for (uint256 i; i < who.length; ++i) {
            id = _next(who, i, id);
            bytes calldata s = sigs[i * 65:i * 65 + 65];
            address a = ecrecover(m, uint8(s[64]), bytes32(s[0:32]), bytes32(s[32:64]));
            if (a == address(0) || a != signers[id]) revert BadSignature();
            seen |= 1 << id;
        }
    }
}

interface IKeyRegistry {
    function keyOf(bytes32 pkHash) external view returns (address, address);
}

/// ML-DSA-65 through ZKNOX's verifier, which takes a 38,112-byte expanded key.
contract ZknoxBridge is BridgeBase {
    uint256 constant KEY = 38112;
    uint256 constant HALF = 19056;
    uint256 constant SIG = 3309;
    bytes4 constant VERIFY = bytes4(keccak256("verify(bytes,bytes32,bytes)"));

    address public immutable verifier;
    IKeyRegistry public immutable registry; // zero: keys are taken on trust
    address[2][] public keyCode; // the expanded key as the code of two contracts
    bytes32[] public keyHash;

    constructor(uint256 t, bytes memory committee, address v, address r) {
        verifier = v;
        registry = IKeyRegistry(r);
        _setCommittee(committee, t);
    }

    /// With a registry the committee is a list of FIPS 204 key hashes, and the registry supplies
    /// their expansions. Without one it is a list of code pairs taken on trust (benchmark only).
    function _install(bytes memory committee) internal override returns (uint256 n) {
        address[2][] memory c;
        if (address(registry) == address(0)) {
            c = abi.decode(committee, (address[2][]));
        } else {
            bytes32[] memory h = abi.decode(committee, (bytes32[]));
            c = new address[2][](h.length);
            for (uint256 i; i < h.length; ++i) {
                (c[i][0], c[i][1]) = registry.keyOf(h[i]);
            }
        }
        n = c.length;
        delete keyCode;
        delete keyHash;
        bytes memory k = new bytes(KEY);
        for (uint256 i; i < n; ++i) {
            (address a, address b) = (c[i][0], c[i][1]);
            if (a.code.length != HALF + 1 || b.code.length != HALF + 1) revert BadLength();
            _halts(a);
            _halts(b);
            assembly ("memory-safe") {
                extcodecopy(a, add(k, 32), 1, HALF)
                extcodecopy(b, add(k, 19088), 1, HALF)
            }
            keyCode.push([a, b]);
            keyHash.push(keccak256(k));
        }
    }

    function _buffer(bytes32 m) private pure returns (uint256 p) {
        bytes4 sel = VERIFY;
        assembly ("memory-safe") {
            p := mload(0x40)
            mstore(0x40, add(p, 41632)) // selector, 3 heads, 2 lengths, key, padded signature
            mstore(p, sel)
            mstore(add(p, 4), 0x60)
            mstore(add(p, 36), m)
            mstore(add(p, 68), 38240) // 0x60 + 32 + KEY
            mstore(add(p, 100), KEY)
            mstore(add(p, 38244), SIG)
        }
    }

    function _call(uint256 p, bytes calldata sigs, uint256 i) private view {
        address v = verifier;
        bytes4 sel = VERIFY;
        bool ok;
        assembly ("memory-safe") {
            calldatacopy(add(p, 38276), add(sigs.offset, mul(i, SIG)), SIG)
            mstore(add(p, 41585), 0)
            ok := staticcall(gas(), v, p, 41604, 0, 32)
            ok := and(and(ok, gt(returndatasize(), 31)), eq(shr(224, mload(0)), shr(224, sel)))
        }
        if (!ok) revert BadSignature();
    }

    function _check(bytes32 m, bytes calldata who, bytes calldata sigs) internal view override returns (uint256 seen) {
        if (sigs.length != who.length * SIG) revert BadLength();
        uint256 p = _buffer(m);
        uint256 id;
        for (uint256 i; i < who.length; ++i) {
            id = _next(who, i, id);
            address a = keyCode[id][0];
            address b = keyCode[id][1];
            assembly ("memory-safe") {
                extcodecopy(a, add(p, 132), 1, HALF)
                extcodecopy(b, add(p, 19188), 1, HALF)
            }
            _call(p, sigs, i);
            seen |= 1 << id;
        }
    }

    /// Same check with the expanded keys supplied in calldata against stored hashes.
    function submitWithKeys(bytes32 root, bytes calldata who, bytes calldata sigs, bytes calldata keys) external {
        if (who.length < threshold) revert BelowThreshold();
        if (sigs.length != who.length * SIG || keys.length != who.length * KEY) revert BadLength();
        uint256 p = _buffer(digest(root));
        uint256 id;
        for (uint256 i; i < who.length; ++i) {
            id = _next(who, i, id);
            bytes32 h;
            assembly ("memory-safe") {
                calldatacopy(add(p, 132), add(keys.offset, mul(i, KEY)), KEY)
                h := keccak256(add(p, 132), KEY)
            }
            if (h != keyHash[id]) revert BadSigner();
            _call(p, sigs, i);
        }
        _accept(root);
    }
}

interface ISkaleFactory {
    function verify(uint8 set, bytes32 pkHash, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool);
}

/// ML-DSA-65 through SKALE's key factory, which expands keys on chain itself.
contract SkaleBridge is BridgeBase {
    ISkaleFactory public immutable factory;
    bytes32[] public pkHash;

    constructor(uint256 t, bytes memory committee, address f) {
        factory = ISkaleFactory(f);
        _setCommittee(committee, t);
    }

    function _install(bytes memory committee) internal override returns (uint256) {
        pkHash = abi.decode(committee, (bytes32[]));
        return pkHash.length;
    }

    function _check(bytes32 m, bytes calldata who, bytes calldata sigs) internal view override returns (uint256 seen) {
        if (sigs.length != who.length * 3309) revert BadLength();
        uint256 id;
        for (uint256 i; i < who.length; ++i) {
            id = _next(who, i, id);
            if (!factory.verify(1, pkHash[id], abi.encodePacked(m), sigs[i * 3309:i * 3309 + 3309])) {
                revert BadSignature();
            }
            seen |= 1 << id;
        }
    }
}

/// Prices a quorum as if an ML-DSA-65 precompile existed. The target is a stand-in that burns
/// the proposed gas and always answers yes, so this contract measures cost and nothing else.
contract PrecompilePriceBridge is BridgeBase {
    address public immutable target;
    address[] public keyCode; // the 1,952-byte FIPS 204 key as code

    constructor(uint256 t, bytes memory committee, address target_) {
        target = target_;
        _setCommittee(committee, t);
    }

    function _install(bytes memory committee) internal override returns (uint256) {
        keyCode = abi.decode(committee, (address[]));
        return keyCode.length;
    }

    function _check(bytes32 m, bytes calldata who, bytes calldata sigs) internal view override returns (uint256 seen) {
        if (sigs.length != who.length * 3309) revert BadLength();
        address v = target;
        uint256 id;
        for (uint256 i; i < who.length; ++i) {
            id = _next(who, i, id);
            address a = keyCode[id];
            bool ok;
            assembly ("memory-safe") {
                let p := mload(0x40)
                extcodecopy(a, p, 1, 1952)
                calldatacopy(add(p, 1952), add(sigs.offset, mul(i, 3309)), 3309)
                mstore(add(p, 5261), m)
                ok := staticcall(gas(), v, p, 5293, 0, 32)
                ok := and(ok, eq(mload(0), 1))
            }
            if (!ok) revert BadSignature();
            seen |= 1 << id;
        }
    }
}

contract PriceStandIn {
    uint256 immutable price;

    constructor(uint256 p) {
        price = p;
    }

    fallback() external {
        uint256 end = gasleft() - price;
        while (gasleft() > end) {}
        assembly {
            mstore(0, 1)
            return(0, 32)
        }
    }
}
