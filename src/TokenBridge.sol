// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {EcdsaBridge} from "./Bridge.sol";

/// Same checks as BridgeBase.execute, but releases real ERC-20 tokens held by the bridge instead of
/// crediting a balance. Benchmark contract: not audited, not for value.
contract TokenBridge is EcdsaBridge {
    error TransferFailed();

    constructor(uint256 t, bytes memory committee) EcdsaBridge(t, committee) {}

    function release(bytes32 root, Message calldata message, bytes32[] calldata proof) external {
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
        (bool ok, bytes memory r) = message.token.call(abi.encodeWithSignature("transfer(address,uint256)", message.to, message.amount));
        if (!ok || message.token.code.length == 0 || (r.length != 0 && !abi.decode(r, (bool)))) revert TransferFailed();
        emit MessageExecuted(leaf);
    }
}
