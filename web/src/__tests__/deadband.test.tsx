import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, beforeAll } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { DeadbandWasmBridge } from '../lib/wasmBridge';
import App from '../App';

let wasm: DeadbandWasmBridge;

beforeAll(async () => {
  const wasmBytes = readFileSync(resolve(__dirname, '../../public/deadband_crypto.wasm'));
  wasm = await DeadbandWasmBridge.loadFromBytes(wasmBytes);
});

describe('Deadband Wasm cryptographic kernel & Swiss console', () => {
  it('generates valid EIP-5564 stealth meta-address and recovers stealth signing key', () => {
    const sPriv = '0x1111111111111111111111111111111111111111111111111111111111111111';
    const vPriv = '0x2222222222222222222222222222222222222222222222222222222222222222';
    const eph = '0x3333333333333333333333333333333333333333333333333333333333333333';

    const bundle = wasm.generateMetaAddress(sPriv, vPriv);
    expect(bundle.meta_address.startsWith('st:bnb:0x')).toBe(true);

    const pay = wasm.deriveStealthPayment(bundle.meta_address, eph);
    expect(pay.stealth_address).toMatch(/^0x[0-9a-f]{40}$/);

    const scan = wasm.scanAnnouncement({
      viewingSecretHex: vPriv,
      spendingSecretHex: sPriv,
      spendingPubHex: bundle.spending_pub_hex,
      ephemeralPubHex: pay.ephemeral_pub_hex,
      viewTag: pay.view_tag,
      stealthAddress: pay.stealth_address,
    });
    expect(scan.matched).toBe(true);
    expect(scan.stealth_priv_hex).toMatch(/^0x[0-9a-f]{64}$/);
  });

  it('short-circuits mismatched 1-byte view tags in Wasm', () => {
    const sPriv = '0x1010101010101010101010101010101010101010101010101010101010101010';
    const vPriv = '0x2020202020202020202020202020202020202020202020202020202020202020';
    const bundle = wasm.generateMetaAddress(sPriv, vPriv);
    const pay = wasm.deriveStealthPayment(
      bundle.meta_address,
      '0x3030303030303030303030303030303030303030303030303030303030303030',
    );
    const scan = wasm.scanAnnouncement({
      viewingSecretHex: vPriv,
      spendingPubHex: bundle.spending_pub_hex,
      ephemeralPubHex: pay.ephemeral_pub_hex,
      viewTag: (pay.view_tag + 1) & 0xff,
      stealthAddress: pay.stealth_address,
    });
    expect(scan.matched).toBe(false);
    expect(scan.view_tag_passed).toBe(false);
  });

  it('signs and self-verifies EIP-712 zero-gas relay claim in Wasm', () => {
    const sPriv = '0x5555555555555555555555555555555555555555555555555555555555555555';
    const vPriv = '0x6666666666666666666666666666666666666666666666666666666666666666';
    const bundle = wasm.generateMetaAddress(sPriv, vPriv);
    const pay = wasm.deriveStealthPayment(
      bundle.meta_address,
      '0x7777777777777777777777777777777777777777777777777777777777777777',
    );
    const scan = wasm.scanAnnouncement({
      viewingSecretHex: vPriv,
      spendingSecretHex: sPriv,
      spendingPubHex: bundle.spending_pub_hex,
      ephemeralPubHex: pay.ephemeral_pub_hex,
      viewTag: pay.view_tag,
      stealthAddress: pay.stealth_address,
    });
    const signed = wasm.signRelayClaim({
      chainId: 97,
      verifyingContract: '0x5FbDB2315678afecb367f032d93F642f64180aa3',
      token: '0xbD875FBC6048461f703691793049Da082CeF9e78',
      stealthOwner: pay.stealth_address,
      destination: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8',
      feeCapMicro: 250000,
      nonce: 0,
      deadline: 1900000000,
      ciphertextTagHex: pay.shared_secret_hash_hex,
      stealthPrivHex: scan.stealth_priv_hex!,
    });
    expect(signed.signer_address.toLowerCase()).toBe(pay.stealth_address.toLowerCase());
    expect([27, 28]).toContain(signed.v);
  });

  it('scores naive burst linkability high and disjoint Poisson schedule near zero', () => {
    const naive = wasm.scoreLinkability([
      { timestamp_ms: 0, circuit_id: 0, upstream_rpc_id: 0, address_group: 1, kind: 'ReadState', leaked_clearnet: false },
      { timestamp_ms: 40, circuit_id: 0, upstream_rpc_id: 0, address_group: 2, kind: 'ReadState', leaked_clearnet: false },
      { timestamp_ms: 120, circuit_id: 0, upstream_rpc_id: 0, address_group: 2, kind: 'BroadcastTx', leaked_clearnet: false },
    ]);
    const sharded = wasm.scoreLinkability([
      { timestamp_ms: 0, circuit_id: 0, upstream_rpc_id: 0, address_group: 1, kind: 'ReadState', leaked_clearnet: false },
      { timestamp_ms: 850, circuit_id: 1, upstream_rpc_id: 1, address_group: 2, kind: 'ReadState', leaked_clearnet: false },
      { timestamp_ms: 2900, circuit_id: 2, upstream_rpc_id: 2, address_group: 3, kind: 'BroadcastTx', leaked_clearnet: false },
      { timestamp_ms: 1400, circuit_id: 2, upstream_rpc_id: 2, address_group: 0, kind: 'CoverChaff', leaked_clearnet: false },
    ]);
    expect(naive.linkability_score).toBeGreaterThan(0.9);
    expect(sharded.linkability_score).toBeLessThan(0.05);
  });

  it('renders Swiss broadsheet console with seeded transfer and Paper/Carbon switch', async () => {
    render(<App initialWasm={wasm} />);
    await waitFor(() => expect(screen.getByText('DEADBAND')).toBeInTheDocument());
    expect(screen.getByText('Confidential Dispatch')).toBeInTheDocument();
    expect(screen.getByText('Zero-BNB Recipient Claim')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Carbon' }));
    expect(document.documentElement.getAttribute('data-sheet')).toBe('carbon');
  });

  it('dispatches a confidential transfer and scans 64 announcements in Wasm', async () => {
    render(<App initialWasm={wasm} />);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Dispatch Confidential Transfer' })).toBeEnabled());

    fireEvent.click(screen.getByRole('button', { name: 'Dispatch Confidential Transfer' }));
    fireEvent.click(screen.getByRole('button', { name: 'Scan 64 Announcements (Wasm)' }));
    await waitFor(() => expect(screen.getByText(/Scanned 64 announcements/i)).toBeInTheDocument());
  });

  it('executes zero-BNB EIP-712 relay claim flow without gas balance', async () => {
    render(<App initialWasm={wasm} />);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Relay Claim (0 BNB)' })).toBeInTheDocument());

    fireEvent.click(screen.getByRole('button', { name: 'Relay Claim (0 BNB)' }));
    await waitFor(() => expect(screen.getByText(/Relayed 1,250\.00 cUSDC from 0\.00 BNB/i)).toBeInTheDocument());
  });

  it('opens selective auditor disclosure drawer and queues Zama ACL read grant', async () => {
    render(<App initialWasm={wasm} />);
    await waitFor(() => expect(screen.getByText(/Selective Auditor Disclosure/i)).toBeInTheDocument());

    fireEvent.click(screen.getByText(/Selective Auditor Disclosure/i));
    fireEvent.click(screen.getByRole('button', { name: 'Grant Read Key' }));
    await waitFor(() => expect(screen.getByText(/Zama ACL FHE\.allow queued/i)).toBeInTheDocument());
  });
});
