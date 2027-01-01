// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {FHE, euint64, externalEuint64} from "@fhevm/solidity/lib/FHE.sol";
import {ERC7984} from "@openzeppelin/confidential-contracts/token/ERC7984/ERC7984.sol";
import {Ownable2Step, Ownable} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {DeadbandZamaBscConfig} from "./DeadbandZamaBscConfig.sol";

/**
 * @title DeadbandConfidentialUSD
 * @notice ERC-7984 confidential stablecoin on BNB Smart Chain Testnet with revocable selective
 *         auditor read-key disclosure via Zama FHE ACL.
 */
contract DeadbandConfidentialUSD is ERC7984, DeadbandZamaBscConfig, Ownable2Step {
    mapping(address holder => mapping(address auditor => uint48 expiry)) private _auditorExpiry;

    event AuditorViewGranted(address indexed holder, address indexed auditor, uint48 untilTimestamp);
    event AuditorViewRevoked(address indexed holder, address indexed auditor);

    error InvalidAuditor(address auditor);
    error InvalidExpiry(uint48 untilTimestamp);

    constructor(address initialOwner)
        ERC7984("Deadband Confidential USD", "dcUSD", "https://cultonochieng.github.io/deadband/token.json")
        Ownable(initialOwner)
    {}

    /**
     * @notice Mint encrypted supply from a clear uint64 amount (owner testnet faucet / treasury wrap).
     */
    function mintClear(address to, uint64 clearAmount) external onlyOwner returns (euint64) {
        euint64 enc = FHE.asEuint64(clearAmount);
        FHE.allowThis(enc);
        return _mint(to, enc);
    }

    /**
     * @notice Mint encrypted supply directly from a Zama external ciphertext and ZK input proof.
     */
    function mintEncrypted(
        address to,
        externalEuint64 encryptedAmount,
        bytes calldata inputProof
    ) external onlyOwner returns (euint64) {
        euint64 enc = FHE.fromExternal(encryptedAmount, inputProof);
        return _mint(to, enc);
    }

    /**
     * @notice Grant a designated compliance auditor read-only FHE ACL access to the caller's
     *         current confidential balance ciphertext until `untilTimestamp`.
     */
    function authorizeAuditorView(address auditor, uint48 untilTimestamp) external {
        if (auditor == address(0) || auditor == msg.sender) {
            revert InvalidAuditor(auditor);
        }
        if (untilTimestamp <= block.timestamp) {
            revert InvalidExpiry(untilTimestamp);
        }
        _auditorExpiry[msg.sender][auditor] = untilTimestamp;
        euint64 bal = confidentialBalanceOf(msg.sender);
        if (FHE.isInitialized(bal)) {
            FHE.allow(bal, auditor);
        }
        emit AuditorViewGranted(msg.sender, auditor, untilTimestamp);
    }

    /**
     * @notice Revoke future compliance disclosure window for an auditor.
     */
    function revokeAuditorView(address auditor) external {
        if (auditor == address(0)) {
            revert InvalidAuditor(auditor);
        }
        _auditorExpiry[msg.sender][auditor] = 0;
        emit AuditorViewRevoked(msg.sender, auditor);
    }

    function auditorViewExpiry(address holder, address auditor) external view returns (uint48) {
        return _auditorExpiry[holder][auditor];
    }

    function isAuditorAuthorized(address holder, address auditor) external view returns (bool) {
        return _auditorExpiry[holder][auditor] > block.timestamp;
    }
}
