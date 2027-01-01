# Deadband

Deadband is a fail-closed RPC de-correlation engine and zero-gas confidential settlement stack for BNB Smart Chain. It pairs an Erlang/OTP 27 supervision tree with a Rust `nym-sdk` Sphinx circuit worker, a browser WebAssembly stealth cryptography kernel, and Zama `ERC-7984` confidential token contracts.

Interactive web console: https://cultonochieng.github.io/deadband/

## What breaks confidential transfers today

Encrypting a token amount on-chain with Zama FHE or routing funds to an `EIP-5564` stealth address solves only half of the problem. Two operational leaks still expose users within seconds:

1. Exit-node RPC burst correlation. Opening a wallet triggers 8 to 14 JSON-RPC calls (`eth_getBalance`, `eth_call`, `eth_getTransactionCount`, `eth_estimateGas`, `eth_sendRawTransaction`) inside a 350 ms window. Even through a single Nym `mix-fetch` proxy, every query exits the same circuit to the same RPC provider in one tight burst, linking the user's primary address to their fresh stealth address.
2. The zero-BNB gas trap. A fresh stealth address receiving confidential `ERC-7984` tokens holds `0.00 BNB`. Sending `0.003 BNB` from an exchange-funded wallet to cover gas creates a permanent on-chain link on BscScan.

## How Deadband closes both sides

1. Rust `deadband-crypto` and `deadband-wasm` handle `EIP-5564` dual-key secp256k1 stealth address derivation, `1-byte` view-tag scanning (skipping 255 of 256 unrelated announcements before elliptic-curve addition), `EIP-712` gasless claim signing with EIP-2 low-S enforcement, and exit-node linkability scoring. Private keys stay inside Wasm memory on the client.
2. Rust `deadband-nym-port` wraps `nym-sdk` (`1.21.6`) over a `{packet, 4}` length-prefixed stdio protocol, pads payloads to uniform `2,413`-byte Sphinx frames, and enforces a fail-closed egress guard that rejects direct clearnet RPC fallbacks (`0` clearnet bytes leaked).
3. Erlang/OTP 27 (`deadband_beam`) supervises three disjoint Rust port workers pinned to separate BSC Testnet RPC providers. Each queried wallet address is assigned via a per-session keyed HMAC and ETS load balancer to a strictly disjoint `(CircuitId, UpstreamRpc)` slot. Transaction broadcasts rotate off the read circuit, and a Poisson epoch scheduler injects stationary cover reads (`eth_blockNumber`) to flatten exit-node burst timing.
4. Solidity contracts on BNB Smart Chain Testnet (`chainId 97`) implement `DeadbandConfidentialUSD` (`ERC-7984` with `ZamaBscConfig` and revocable selective auditor disclosure via `FHE.allow`) alongside `DeadbandStealthVault` (`ERC-5564` announcements + `EIP-712` gasless relayer claims so fresh `0.00 BNB` wallets settle without funding gas).

## Live BSC Testnet Zama protocol anchors (Chain ID 97)

- Zama `cUSDCMock` (`ERC-7984`): `0xbD875FBC6048461f703691793049Da082CeF9e78`
- Zama underlying mock USDC: `0xF468c93b4F9c5Fc72698d0674B7C5c61ceD124DC`
- Zama `BNB_ACL_HOST`: `0x9Adac873Ae2f737AF011f0778305Cff0B220ac36`
- Zama `BNB_FHEVM_EXECUTOR`: `0x24f6bBCd97E2FE90E43cb9C32B89A9828d8Ece08`

## Repository layout

- `crates/deadband-crypto/`: `#![no_std]` secp256k1 `EIP-5564` stealth math, `EIP-712` typed-data signing, and RPC burst linkability scoring (21 unit tests).
- `crates/deadband-wasm/`: C-ABI WebAssembly bridge compiled to `web/public/deadband_crypto.wasm`.
- `crates/deadband-nym-port/`: Native Rust `nym-sdk` 1.21.6 Sphinx worker and fail-closed egress guard speaking Erlang `{packet, 4}` frames (5 unit tests + live Nym Mainnet Sphinx handshake recorded in `docs/live_nym_proof.json`).
- `otp/`: Zero-dependency Erlang/OTP 27 supervision tree, address-circuit isolator, Poisson cover-traffic scheduler, ETS rate limiter, and hardened HTTP/WebSocket daemon on `127.0.0.1:8787` (15 EUnit tests verifying live Erlang-to-Rust OS Port integration and hot failover).
- `contracts/`: Solidity `0.8.27` (`evmVersion: cancun`, `viaIR`) `DeadbandConfidentialUSD` (`ERC-7984`) and `DeadbandStealthVault` (`EIP-5564` + `EIP-712` zero-gas claims) with 21 Hardhat tests including cross-language Rust/Wasm `EIP-712` EVM verification.
- `web/`: React 19 + TypeScript Swiss ledger console with dual-trace RPC de-correlation oscilloscope and 8 Vitest tests.

## Live Nym Mainnet verification

Running `python3 scripts/prove_live_nym.py` connects `deadband-nym-port --mode live-nym` directly to the live Nym Mainnet 3-hop Sphinx mixnet. The captured transcript in `docs/live_nym_proof.json` confirms an active ephemeral Nym client address on gateway `H7GQSo9LVdYy3LaKJT8jmAKYBxjD83yDYs3CrVgtVzyL`, uniform `2,413`-byte Sphinx packet framing, and `0` clearnet bytes leaked under an active leak probe.

## Quick start and verification

Run the complete test suite across Rust, Erlang/OTP 27, Solidity, and the browser console:

```bash
make test
```

Start the Erlang/OTP 27 + Rust mixnet daemon (`127.0.0.1:8787`) and web console (`127.0.0.1:4173`):

```bash
make start-daemon
cd web && npm run preview
```

Any wallet or script can point its BSC Testnet RPC URL to `http://127.0.0.1:8787/rpc` and inspect live routing proofs at `http://127.0.0.1:8787/api/audit-report`.
