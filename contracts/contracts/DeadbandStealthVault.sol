// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {FHE, ebool, euint64, externalEuint64} from "@fhevm/solidity/lib/FHE.sol";
import {IERC7984} from "@openzeppelin/confidential-contracts/interfaces/IERC7984.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Ownable2Step, Ownable} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {DeadbandZamaBscConfig} from "./DeadbandZamaBscConfig.sol";

/**
 * @title DeadbandStealthVault
 * @notice EIP-5564 stealth announcement registry paired with Zama ERC-7984 confidential escrow
 *         and EIP-712 zero-gas relayer settlement. Eliminates the 0.00 BNB fresh-wallet gas trap.
 */
contract DeadbandStealthVault is DeadbandZamaBscConfig, EIP712, ReentrancyGuard, Ownable2Step {
    uint256 public constant EIP5564_SCHEME_ID = 1;

    bytes32 public constant RELAY_CLAIM_TYPEHASH = keccak256(
        "RelayClaim(address token,address stealthOwner,address destination,uint64 feeCapMicro,uint256 nonce,uint256 deadline,bytes32 ciphertextTag)"
    );

    uint64 public maxProtocolFeeMicro;
    bool public paused;
    uint256 public announcementCount;

    mapping(address token => mapping(address stealthOwner => euint64)) private _escrowed;
    mapping(address stealthOwner => uint256) public nonces;

    /// @notice Standard ERC-5564 announcement event; metadata[0] is the 1-byte view tag.
    event Announcement(
        uint256 indexed schemeId,
        address indexed stealthAddress,
        address indexed caller,
        bytes ephemeralPubKey,
        bytes metadata
    );

    event ConfidentialStealthDeposit(
        address indexed token,
        address indexed stealthAddress,
        bytes32 indexed ciphertextTag,
        uint8 viewTag
    );

    event GaslessStealthClaimed(
        address indexed token,
        address indexed stealthOwner,
        address indexed destination,
        address relayer,
        uint256 nonce,
        bytes32 ciphertextTag
    );

    event ProtocolPauseUpdated(bool paused);
    event MaxFeeUpdated(uint64 maxFeeMicro);

    error VaultPaused();
    error InvalidAddress();
    error InvalidEphemeralKeyLength(uint256 length);
    error DeadlineExpired(uint256 deadline, uint256 currentTimestamp);
    error FeeExceedsCap(uint64 fee, uint64 cap);
    error FeeExceedsProtocolMax(uint64 fee, uint64 maxAllowed);
    error InvalidSignature(address recovered, address expected);
    error EmptyStealthEscrow();

    modifier whenNotPaused() {
        if (paused) revert VaultPaused();
        _;
    }

    constructor(address initialOwner, uint64 initialMaxFeeMicro)
        EIP712("DeadbandStealthVault", "1")
        Ownable(initialOwner)
    {
        maxProtocolFeeMicro = initialMaxFeeMicro;
    }

    function setPaused(bool nextPaused) external onlyOwner {
        paused = nextPaused;
        emit ProtocolPauseUpdated(nextPaused);
    }

    function setMaxProtocolFeeMicro(uint64 nextMax) external onlyOwner {
        maxProtocolFeeMicro = nextMax;
        emit MaxFeeUpdated(nextMax);
    }

    function domainSeparatorV4() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    function escrowedConfidentialBalance(address token, address stealthOwner) external view returns (euint64) {
        return _escrowed[token][stealthOwner];
    }

    /**
     * @notice Deposit confidential ERC-7984 tokens into stealth escrow using an external ciphertext + proof.
     *         Caller must first set this vault as an ERC-7984 operator on `token`.
     */
    function depositConfidentialStealth(
        address token,
        address stealthAddress,
        externalEuint64 encryptedAmount,
        bytes calldata inputProof,
        bytes calldata ephemeralPubKey,
        uint8 viewTag,
        bytes32 ciphertextTag
    ) external nonReentrant whenNotPaused returns (euint64 deposited) {
        _validateStealthParams(token, stealthAddress, ephemeralPubKey);
        deposited = IERC7984(token).confidentialTransferFrom(
            msg.sender,
            address(this),
            encryptedAmount,
            inputProof
        );
        _creditAndAnnounce(token, stealthAddress, deposited, ephemeralPubKey, viewTag, ciphertextTag);
    }

    /**
     * @notice Deposit confidential ERC-7984 tokens using an already ACL-authorized euint64 handle.
     */
    function depositConfidentialHandle(
        address token,
        address stealthAddress,
        euint64 amount,
        bytes calldata ephemeralPubKey,
        uint8 viewTag,
        bytes32 ciphertextTag
    ) external nonReentrant whenNotPaused returns (euint64 deposited) {
        _validateStealthParams(token, stealthAddress, ephemeralPubKey);
        FHE.allowTransient(amount, token);
        deposited = IERC7984(token).confidentialTransferFrom(msg.sender, address(this), amount);
        _creditAndAnnounce(token, stealthAddress, deposited, ephemeralPubKey, viewTag, ciphertextTag);
    }

    /**
     * @notice Compute the exact EIP-712 digest expected from the Rust/Wasm stealth client.
     */
    function relayClaimDigest(
        address token,
        address stealthOwner,
        address destination,
        uint64 feeCapMicro,
        uint256 nonce,
        uint256 deadline,
        bytes32 ciphertextTag
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                RELAY_CLAIM_TYPEHASH,
                token,
                stealthOwner,
                destination,
                feeCapMicro,
                nonce,
                deadline,
                ciphertextTag
            )
        );
        return _hashTypedDataV4(structHash);
    }

    /**
     * @notice Settle a stealth recipient's confidential escrow to `destination` without requiring
     *         any BNB gas in `stealthOwner`. Relayer (`msg.sender`) pays BNB gas and optionally
     *         receives `relayerFeeMicro <= feeCapMicro` in encrypted ERC-7984 units.
     */
    function executeGaslessClaim(
        address token,
        address stealthOwner,
        address destination,
        uint64 feeCapMicro,
        uint64 relayerFeeMicro,
        uint256 deadline,
        bytes32 ciphertextTag,
        bytes calldata signature
    ) external nonReentrant whenNotPaused {
        if (token == address(0) || stealthOwner == address(0) || destination == address(0)) {
            revert InvalidAddress();
        }
        if (block.timestamp > deadline) {
            revert DeadlineExpired(deadline, block.timestamp);
        }
        if (relayerFeeMicro > feeCapMicro) {
            revert FeeExceedsCap(relayerFeeMicro, feeCapMicro);
        }
        if (relayerFeeMicro > maxProtocolFeeMicro) {
            revert FeeExceedsProtocolMax(relayerFeeMicro, maxProtocolFeeMicro);
        }

        uint256 currentNonce = nonces[stealthOwner];
        bytes32 digest = relayClaimDigest(
            token,
            stealthOwner,
            destination,
            feeCapMicro,
            currentNonce,
            deadline,
            ciphertextTag
        );
        address recovered = ECDSA.recover(digest, signature);
        if (recovered != stealthOwner) {
            revert InvalidSignature(recovered, stealthOwner);
        }

        euint64 bal = _escrowed[token][stealthOwner];
        if (!FHE.isInitialized(bal)) {
            revert EmptyStealthEscrow();
        }

        // Effects before interactions: increment nonce and zero out escrowed handle
        nonces[stealthOwner] = currentNonce + 1;
        euint64 zero = FHE.asEuint64(0);
        FHE.allowThis(zero);
        FHE.allow(zero, stealthOwner);
        _escrowed[token][stealthOwner] = zero;

        // Branchless FHE fee deduction so balance cannot underflow or leak via revert
        euint64 reqFee = FHE.asEuint64(relayerFeeMicro);
        ebool canPayFee = FHE.le(reqFee, bal);
        euint64 actualFee = FHE.select(canPayFee, reqFee, zero);
        euint64 netPayout = FHE.sub(bal, actualFee);

        FHE.allowThis(netPayout);
        FHE.allowTransient(netPayout, token);
        IERC7984(token).confidentialTransfer(destination, netPayout);

        if (relayerFeeMicro > 0) {
            FHE.allowThis(actualFee);
            FHE.allowTransient(actualFee, token);
            IERC7984(token).confidentialTransfer(msg.sender, actualFee);
        }

        emit GaslessStealthClaimed(
            token,
            stealthOwner,
            destination,
            msg.sender,
            currentNonce,
            ciphertextTag
        );
    }

    function _validateStealthParams(
        address token,
        address stealthAddress,
        bytes calldata ephemeralPubKey
    ) internal pure {
        if (token == address(0) || stealthAddress == address(0)) {
            revert InvalidAddress();
        }
        if (ephemeralPubKey.length != 33) {
            revert InvalidEphemeralKeyLength(ephemeralPubKey.length);
        }
    }

    function _creditAndAnnounce(
        address token,
        address stealthAddress,
        euint64 deposited,
        bytes calldata ephemeralPubKey,
        uint8 viewTag,
        bytes32 ciphertextTag
    ) internal {
        euint64 prev = _escrowed[token][stealthAddress];
        euint64 updated = FHE.isInitialized(prev) ? FHE.add(prev, deposited) : deposited;
        FHE.allowThis(updated);
        FHE.allow(updated, stealthAddress);
        _escrowed[token][stealthAddress] = updated;

        announcementCount += 1;
        bytes memory meta = abi.encodePacked(viewTag, token, ciphertextTag);
        emit Announcement(EIP5564_SCHEME_ID, stealthAddress, msg.sender, ephemeralPubKey, meta);
        emit ConfidentialStealthDeposit(token, stealthAddress, ciphertextTag, viewTag);
    }
}
