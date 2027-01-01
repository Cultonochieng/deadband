# Deadband threat model and security controls

This document states what Deadband protects, what remains visible on-chain, and how each layer behaves under failure.

## Adversary model

1. Passive RPC exit observer. An RPC provider (or network observer at the exit gateway) sees plaintext JSON-RPC methods, query arguments, and arrival timestamps, and tries to cluster addresses belonging to one wallet or correlate `eth_getBalance` / `eth_getTransactionCount` reads with a subsequent `eth_sendRawTransaction`.
2. Network traffic observer. An ISP or local observer watches outbound sockets from the client machine for clearnet DNS or TCP fallbacks whenever a mixnet gateway drops.
3. On-chain graph analyst. An observer inspecting BNB Smart Chain blocks tries to link a recipient's stealth address to a KYC funding source via gas top-ups or plaintext transfer amounts.
4. Malicious relayer or replay attacker. An untrusted relayer attempts to alter a zero-gas `EIP-712` claim destination, inflate the fee cap, replay an executed signature across nonces or chains, or forge a high-S malleated ECDSA signature.

## What stays private vs. what stays public

Private under Deadband:
- Client IP address relative to BSC RPC endpoints (stripped by the 3-hop Nym Sphinx mixnet).
- Cross-address session linkage across exit RPC providers (each queried address is pinned by keyed session HMAC to a disjoint Nym circuit and distinct upstream RPC endpoint).
- Read-to-broadcast timing bursts (separated across circuits and Poisson-distributed epochs padded with `2,413`-byte uniform cover queries).
- Confidential token balances and transfer amounts (encrypted as `euint64` ciphertext handles under Zama `ERC-7984` on BSC Testnet).
- Link between stealth recipient and exchange funding wallets (recipients settle from `0.00 BNB` via `EIP-712` gasless relayer claims).

Public by design on BNB Smart Chain:
- One-time stealth addresses, ephemeral public keys, and `1-byte` view tags emitted by `ERC-5564` `Announcement` events.
- Relayer EOA address submitting the outer transaction and the chosen withdrawal destination address at claim time.
- Selective auditor ciphertext handles explicitly authorized by a token holder via `authorizeAuditorView`.

## BEAM VM and fail-closed hardening

- Atom table protection. Untrusted JSON keys and HTTP headers are parsed with OTP 27 `json:decode/1` into binary-keyed maps. Neither `binary_to_atom/2` nor `list_to_atom/1` is called on external input.
- Bounded memory. HTTP bodies cap at `65,536` bytes (`413 Payload Too Large`), WebSocket frames cap at `16,384` bytes, idle sockets close after `60,000 ms`, and ETS telemetry rings cap at `512` entries.
- Let-it-crash failover without clearnet leaks. Killing any Rust `deadband-nym-port` worker triggers supervisor restart and standby Sphinx circuit failover. `allow_clearnet` is hardcoded to `false`; if all mixnet circuits fail, requests return HTTP `502` rather than opening a clearnet socket.
- Constant-time auth and HTTP headers. Optional relayer tokens compare via `crypto:hash_equals/2`. Every HTTP response carries `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `Permissions-Policy`.
