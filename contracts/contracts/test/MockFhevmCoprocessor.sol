// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {FheType} from "@fhevm/solidity/lib/FheType.sol";

/**
 * @title MockFhevmCoprocessor
 * @notice Local Hardhat test harness installed via hardhat_setCode at Zama's local
 *         Coprocessor and ACL addresses so FHEVM ERC-7984 arithmetic and ACL permissions
 *         execute deterministically in offline unit tests.
 */
contract MockFhevmCoprocessor {
    mapping(bytes32 handle => uint256 value) public clearValue;
    mapping(bytes32 handle => bool exists) public initialized;
    mapping(bytes32 handle => mapping(address account => bool allowed)) private _allowed;
    uint256 private _counter;

    function _nextHandle(uint256 val, FheType ftype) internal returns (bytes32 h) {
        _counter += 1;
        bytes32 raw = keccak256(abi.encodePacked(block.chainid, _counter, val, uint8(ftype)));
        // Embed FheType byte at index 30 matching @fhevm/solidity handle layout conventions
        uint256 mask = ~(uint256(0xff) << 8);
        h = bytes32((uint256(raw) & mask) | (uint256(uint8(ftype)) << 8));
        clearValue[h] = val;
        initialized[h] = true;
        _allowed[h][msg.sender] = true;
    }

    function _val(bytes32 h, bytes1 scalarByte) internal view returns (uint256) {
        if (scalarByte == 0x01) {
            return uint256(h);
        }
        return clearValue[h];
    }

    // --- IFHEVMExecutor ---

    function trivialEncrypt(uint256 ct, FheType toType) external returns (bytes32) {
        return _nextHandle(ct, toType);
    }

    function verifyInput(
        bytes32 inputHandle,
        address callerAddress,
        bytes memory,
        FheType inputType
    ) external returns (bytes32) {
        bytes32 h = _nextHandle(uint256(inputHandle), inputType);
        _allowed[h][callerAddress] = true;
        return h;
    }

    function fheAdd(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32) {
        uint256 a = clearValue[lhs];
        uint256 b = _val(rhs, scalarByte);
        unchecked {
            return _nextHandle(uint64(a + b), FheType.Uint64);
        }
    }

    function fheSub(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32) {
        uint256 a = clearValue[lhs];
        uint256 b = _val(rhs, scalarByte);
        unchecked {
            return _nextHandle(uint64(a - b), FheType.Uint64);
        }
    }

    function fheLe(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32) {
        uint256 a = clearValue[lhs];
        uint256 b = _val(rhs, scalarByte);
        return _nextHandle(a <= b ? 1 : 0, FheType.Bool);
    }

    function fheGe(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32) {
        uint256 a = clearValue[lhs];
        uint256 b = _val(rhs, scalarByte);
        return _nextHandle(a >= b ? 1 : 0, FheType.Bool);
    }

    function fheLt(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32) {
        uint256 a = clearValue[lhs];
        uint256 b = _val(rhs, scalarByte);
        return _nextHandle(a < b ? 1 : 0, FheType.Bool);
    }

    function fheGt(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32) {
        uint256 a = clearValue[lhs];
        uint256 b = _val(rhs, scalarByte);
        return _nextHandle(a > b ? 1 : 0, FheType.Bool);
    }

    function fheEq(bytes32 lhs, bytes32 rhs, bytes1 scalarByte) external returns (bytes32) {
        uint256 a = clearValue[lhs];
        uint256 b = _val(rhs, scalarByte);
        return _nextHandle(a == b ? 1 : 0, FheType.Bool);
    }

    function fheIfThenElse(bytes32 control, bytes32 ifTrue, bytes32 ifFalse) external returns (bytes32) {
        uint256 chosen = clearValue[control] != 0 ? clearValue[ifTrue] : clearValue[ifFalse];
        return _nextHandle(chosen, FheType.Uint64);
    }

    // --- IACL ---

    function allow(bytes32 handle, address account) external {
        _allowed[handle][account] = true;
    }

    function allowTransient(bytes32 handle, address account) external {
        _allowed[handle][account] = true;
    }

    function isAllowed(bytes32 handle, address account) external view returns (bool) {
        if (handle == bytes32(0)) return true;
        return _allowed[handle][account];
    }

    function persistAllowed(bytes32 handle, address account) external view returns (bool) {
        return _allowed[handle][account];
    }

    function allowForDecryption(bytes32[] memory) external {}
}
