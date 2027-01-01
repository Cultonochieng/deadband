// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {FHE} from "@fhevm/solidity/lib/FHE.sol";
import {CoprocessorConfig} from "@fhevm/solidity/lib/Impl.sol";
import {ZamaConfig} from "@fhevm/solidity/config/ZamaConfig.sol";

/**
 * @title DeadbandZamaBscConfig
 * @notice Configures Zama FHEVM coprocessor addresses for BNB Smart Chain Testnet (chainId 97)
 *         using Zama's published BSC testnet protocol registry, and Zama local addresses on Hardhat (31337).
 */
abstract contract DeadbandZamaBscConfig {
    error UnsupportedFhevmChain(uint256 chainId);

    // Verified Zama Protocol Registry addresses on BNB Smart Chain Testnet (chainId 97)
    address internal constant BSC_TESTNET_ACL = 0x9Adac873Ae2f737AF011f0778305Cff0B220ac36;
    address internal constant BSC_TESTNET_EXECUTOR = 0x24f6bBCd97E2FE90E43cb9C32B89A9828d8Ece08;
    address internal constant BSC_TESTNET_HCU_LIMIT = 0x7bDfa66E82659de3e47C6bc69E97B82f7142441E;

    constructor() {
        if (block.chainid == 97) {
            FHE.setCoprocessor(
                CoprocessorConfig({
                    ACLAddress: BSC_TESTNET_ACL,
                    CoprocessorAddress: BSC_TESTNET_EXECUTOR,
                    KMSVerifierAddress: BSC_TESTNET_HCU_LIMIT
                })
            );
        } else if (block.chainid == 31337 || block.chainid == 1 || block.chainid == 11155111) {
            FHE.setCoprocessor(ZamaConfig.getEthereumCoprocessorConfig());
        } else {
            revert UnsupportedFhevmChain(block.chainid);
        }
    }

    function fhevmProtocolChainId() external view returns (uint256) {
        return block.chainid;
    }
}
