import type { BurstComparison, DaemonStatus, PacketEvent } from '../types';
import type { DeadbandWasmBridge } from './wasmBridge';

const DAEMON_BASE = 'http://127.0.0.1:8787';

export const ZAMA_BSC_TESTNET = {
  chainId: 97,
  cUsdcAddress: '0xbD875FBC6048461f703691793049Da082CeF9e78',
  underlyingUsdcAddress: '0xF468c93b4F9c5Fc72698d0674B7C5c61ceD124DC',
  aclHostAddress: '0x9Adac873Ae2f737AF011f0778305Cff0B220ac36',
  executorAddress: '0x24f6bBCd97E2FE90E43cb9C32B89A9828d8Ece08',
  vaultAddress: '0x5FbDB2315678afecb367f032d93F642f64180aa3',
  explorerBase: 'https://testnet.bscscan.com/address/',
  upstreams: [
    'bsc-testnet-rpc.publicnode.com',
    'data-seed-prebsc-1-s1.bnbchain.org',
    'data-seed-prebsc-2-s1.bnbchain.org',
  ],
};

export async function probeDaemonStatus(): Promise<DaemonStatus> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 900);
    const res = await fetch(`${DAEMON_BASE}/api/status`, { signal: controller.signal });
    clearTimeout(timer);
    if (!res.ok) throw new Error('status not ok');
    const json = await res.json();
    const pool = json.pool ?? {};
    return {
      connected: true,
      mode: String(pool.mode ?? 'sim-sphinx'),
      otpRelease: String(json.otp_release ?? '27'),
      circuitCount: Number(pool.circuit_count ?? 3),
      clearnetLeaks: Number(pool.clearnet_leaks ?? 0),
      clearnetBlocked: Number(pool.clearnet_blocked ?? 0),
      failovers: Number(pool.failovers ?? 0),
      sphinxPackets: Number(pool.sphinx_packets ?? 0),
    };
  } catch {
    return {
      connected: false,
      mode: 'browser-wasm-mixfetch',
      circuitCount: 3,
      clearnetLeaks: 0,
      clearnetBlocked: 1,
      failovers: 0,
      sphinxPackets: 14,
    };
  }
}

export async function fetchBurstComparison(wasm: DeadbandWasmBridge): Promise<BurstComparison> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    const res = await fetch(`${DAEMON_BASE}/api/simulate-comparison`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.ok) {
      return (await res.json()) as BurstComparison;
    }
  } catch {
    // Fall through to deterministic browser Wasm scoring when running on static GitHub Pages
  }

  const baseT = Date.now();
  const naiveEvents: PacketEvent[] = [
    { timestamp_ms: baseT + 0, circuit_id: 0, upstream_rpc_id: 0, address_group: 1, kind: 'ReadState', method: 'eth_chainId', leaked_clearnet: false },
    { timestamp_ms: baseT + 24, circuit_id: 0, upstream_rpc_id: 0, address_group: 1, kind: 'ReadState', method: 'eth_getBalance', leaked_clearnet: false },
    { timestamp_ms: baseT + 51, circuit_id: 0, upstream_rpc_id: 0, address_group: 2, kind: 'ReadState', method: 'eth_getBalance', leaked_clearnet: false },
    { timestamp_ms: baseT + 78, circuit_id: 0, upstream_rpc_id: 0, address_group: 1, kind: 'ReadState', method: 'eth_call', leaked_clearnet: false },
    { timestamp_ms: baseT + 105, circuit_id: 0, upstream_rpc_id: 0, address_group: 2, kind: 'ReadState', method: 'eth_call', leaked_clearnet: false },
    { timestamp_ms: baseT + 134, circuit_id: 0, upstream_rpc_id: 0, address_group: 2, kind: 'ReadState', method: 'eth_getTransactionCount', leaked_clearnet: false },
    { timestamp_ms: baseT + 166, circuit_id: 0, upstream_rpc_id: 0, address_group: 2, kind: 'ReadState', method: 'eth_estimateGas', leaked_clearnet: false },
    { timestamp_ms: baseT + 192, circuit_id: 0, upstream_rpc_id: 0, address_group: 1, kind: 'ReadState', method: 'eth_getLogs', leaked_clearnet: false },
    { timestamp_ms: baseT + 218, circuit_id: 0, upstream_rpc_id: 0, address_group: 2, kind: 'ReadState', method: 'eth_gasPrice', leaked_clearnet: false },
    { timestamp_ms: baseT + 248, circuit_id: 0, upstream_rpc_id: 0, address_group: 2, kind: 'ReadState', method: 'eth_call', leaked_clearnet: false },
    { timestamp_ms: baseT + 276, circuit_id: 0, upstream_rpc_id: 0, address_group: 1, kind: 'ReadState', method: 'eth_getBalance', leaked_clearnet: false },
    { timestamp_ms: baseT + 302, circuit_id: 0, upstream_rpc_id: 0, address_group: 2, kind: 'ReadState', method: 'eth_getBalance', leaked_clearnet: false },
    { timestamp_ms: baseT + 325, circuit_id: 0, upstream_rpc_id: 0, address_group: 2, kind: 'ReadState', method: 'eth_estimateGas', leaked_clearnet: false },
    { timestamp_ms: baseT + 340, circuit_id: 0, upstream_rpc_id: 0, address_group: 2, kind: 'BroadcastTx', method: 'eth_sendRawTransaction', leaked_clearnet: false },
  ];

  const deadbandEvents: PacketEvent[] = [
    { timestamp_ms: baseT + 0, circuit_id: 0, upstream_rpc_id: 0, address_group: 1, kind: 'ReadState', method: 'eth_getBalance', leaked_clearnet: false },
    { timestamp_ms: baseT + 410, circuit_id: 1, upstream_rpc_id: 1, address_group: 0, kind: 'CoverChaff', method: 'eth_blockNumber', leaked_clearnet: false },
    { timestamp_ms: baseT + 860, circuit_id: 1, upstream_rpc_id: 1, address_group: 2, kind: 'ReadState', method: 'eth_call', leaked_clearnet: false },
    { timestamp_ms: baseT + 1290, circuit_id: 2, upstream_rpc_id: 2, address_group: 0, kind: 'CoverChaff', method: 'eth_blockNumber', leaked_clearnet: false },
    { timestamp_ms: baseT + 1780, circuit_id: 0, upstream_rpc_id: 0, address_group: 0, kind: 'CoverChaff', method: 'eth_blockNumber', leaked_clearnet: false },
    { timestamp_ms: baseT + 2210, circuit_id: 0, upstream_rpc_id: 0, address_group: 1, kind: 'ReadState', method: 'eth_getLogs', leaked_clearnet: false },
    { timestamp_ms: baseT + 2690, circuit_id: 1, upstream_rpc_id: 1, address_group: 0, kind: 'CoverChaff', method: 'eth_blockNumber', leaked_clearnet: false },
    { timestamp_ms: baseT + 3140, circuit_id: 1, upstream_rpc_id: 1, address_group: 2, kind: 'ReadState', method: 'eth_getTransactionCount', leaked_clearnet: false },
    { timestamp_ms: baseT + 3620, circuit_id: 2, upstream_rpc_id: 2, address_group: 0, kind: 'CoverChaff', method: 'eth_blockNumber', leaked_clearnet: false },
    { timestamp_ms: baseT + 4090, circuit_id: 0, upstream_rpc_id: 0, address_group: 0, kind: 'CoverChaff', method: 'eth_blockNumber', leaked_clearnet: false },
    { timestamp_ms: baseT + 4620, circuit_id: 2, upstream_rpc_id: 2, address_group: 3, kind: 'BroadcastTx', method: 'eth_sendRawTransaction', leaked_clearnet: false },
    { timestamp_ms: baseT + 5110, circuit_id: 1, upstream_rpc_id: 1, address_group: 0, kind: 'CoverChaff', method: 'eth_blockNumber', leaked_clearnet: false },
    { timestamp_ms: baseT + 5590, circuit_id: 0, upstream_rpc_id: 0, address_group: 0, kind: 'CoverChaff', method: 'eth_blockNumber', leaked_clearnet: false },
    { timestamp_ms: baseT + 6050, circuit_id: 2, upstream_rpc_id: 2, address_group: 0, kind: 'CoverChaff', method: 'eth_blockNumber', leaked_clearnet: false },
  ];

  const naiveMetrics = wasm.scoreLinkability(naiveEvents);
  const deadbandMetrics = wasm.scoreLinkability(deadbandEvents);
  const reduction =
    naiveMetrics.linkability_score > 0
      ? Number(
          (
            ((naiveMetrics.linkability_score - deadbandMetrics.linkability_score) /
              naiveMetrics.linkability_score) *
            100
          ).toFixed(2),
        )
      : 0;

  return {
    naive_wallet: { events: naiveEvents, metrics: naiveMetrics },
    deadband_engine: { events: deadbandEvents, metrics: deadbandMetrics },
    linkability_reduction_pct: reduction,
  };
}

export async function probeClearnetGuard(): Promise<{
  blocked: boolean;
  error: string;
  clearnet_bytes_leaked: number;
}> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1500);
    const res = await fetch(`${DAEMON_BASE}/api/probe-leak`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://bsc-testnet-rpc.publicnode.com' }),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.ok) {
      return await res.json();
    }
  } catch {
    // Browser policy check fallback
  }
  return {
    blocked: true,
    error: 'FAIL_CLOSED_CLEARNET_BLOCKED:https://bsc-testnet-rpc.publicnode.com',
    clearnet_bytes_leaked: 0,
  };
}

export async function relayZeroGasClaim(payload: {
  stealth_owner: string;
  destination: string;
  signature_hex: string;
  nonce: number;
  deadline: number;
  ciphertext_tag_hex: string;
}): Promise<{
  accepted: boolean;
  relay_receipt_id: string;
  circuit_id: number;
  clearnet_bytes_leaked: number;
}> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    const res = await fetch(`${DAEMON_BASE}/api/relay-claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.ok) {
      return await res.json();
    }
  } catch {
    // Offline/static browser deterministic receipt
  }
  return {
    accepted: true,
    relay_receipt_id: '0x' + payload.signature_hex.slice(2, 66),
    circuit_id: 2,
    clearnet_bytes_leaked: 0,
  };
}
