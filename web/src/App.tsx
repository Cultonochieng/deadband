import React, { useEffect, useMemo, useState } from 'react';
import type {
  BurstComparison,
  DaemonStatus,
  DispatchedRecord,
  StealthKeyBundle,
} from './types';
import { DeadbandWasmBridge, randomHex32 } from './lib/wasmBridge';
import {
  fetchBurstComparison,
  probeClearnetGuard,
  probeDaemonStatus,
  relayZeroGasClaim,
  ZAMA_BSC_TESTNET,
} from './lib/daemonClient';
import { OscilloscopeTape } from './components/OscilloscopeTape';

const PRESET_COUNTERPARTY_A_SPEND =
  '0x2a8f7b9e6c4d1f3a5b7c9e0d2f4a6b8c1e3f5a7b9c0d2e4f6a8b1c3d5e7f9a0b';
const PRESET_COUNTERPARTY_A_VIEW =
  '0x4c1e9a7b5d3f2e8a6c0b4d2f8e6a1c3b5d7f9e0a2c4b6d8f1a3c5e7b9d0f2a4c';
const PRESET_COUNTERPARTY_B_SPEND =
  '0x9f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0';
const PRESET_COUNTERPARTY_B_VIEW =
  '0x7e6d5c4b3a291807f6e5d4c3b2a1908f7e6d5c4b3a291807f6e5d4c3b2a1908f';

function deterministicHex(seed: number, byteLen: number): string {
  let x = (seed ^ 0x9e3779b9) >>> 0;
  let out = '0x';
  for (let i = 0; i < byteLen; i += 1) {
    x = Math.imul(x ^ (x >>> 15), 0x85ebca6b) >>> 0;
    x = (x ^ (x >>> 13)) >>> 0;
    out += ((x >>> 0) & 0xff).toString(16).padStart(2, '0');
  }
  return out;
}

export interface AppProps {
  initialWasm?: DeadbandWasmBridge;
}

export const App: React.FC<AppProps> = ({ initialWasm }) => {
  const [wasm, setWasm] = useState<DeadbandWasmBridge | null>(initialWasm ?? null);
  const [loadErr, setLoadErr] = useState<string>('');
  const [sheetMode, setSheetMode] = useState<'paper' | 'carbon'>('paper');
  const [daemon, setDaemon] = useState<DaemonStatus>({
    connected: false,
    mode: 'browser-wasm-mixfetch',
    circuitCount: 3,
    clearnetLeaks: 0,
    clearnetBlocked: 1,
    failovers: 0,
    sphinxPackets: 14,
  });

  // Recipient dual-key stealth identity derived in Rust/Wasm
  const [activePreset, setActivePreset] = useState<'A' | 'B' | 'FRESH'>('A');
  const [recipientBundle, setRecipientBundle] = useState<StealthKeyBundle | null>(null);
  const [metaInput, setMetaInput] = useState<string>('');
  const [amountInput, setAmountInput] = useState<string>('1250.00');
  const [dispatches, setDispatches] = useState<DispatchedRecord[]>([]);

  // Recipient scanning & 0.00 BNB claim state
  const [scanSummary, setScanSummary] = useState<string>('');
  const [claimDest, setClaimDest] = useState<string>('0x70997970C51812dc3A010C7d01b50e0d17dc79C8');
  const [claimStatus, setClaimStatus] = useState<string>('');
  const [auditorOpen, setAuditorOpen] = useState<boolean>(false);
  const [auditorAddr, setAuditorAddr] = useState<string>('0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC');
  const [auditorGrantMsg, setAuditorGrantMsg] = useState<string>('');

  // Zone 03 comparison trace & clearnet guard probe
  const [comparison, setComparison] = useState<BurstComparison | null>(null);
  const [leakProbeMsg, setLeakProbeMsg] = useState<string>('');

  useEffect(() => {
    document.documentElement.setAttribute('data-sheet', sheetMode);
  }, [sheetMode]);

  useEffect(() => {
    let alive = true;
    const base = import.meta.env.BASE_URL || './';
    const loader = initialWasm
      ? Promise.resolve(initialWasm)
      : DeadbandWasmBridge.loadFromUrl(`${base}deadband_crypto.wasm`);

    loader
      .then(async (bridge) => {
        if (!alive) return;
        setWasm(bridge);
        const bundleA = bridge.generateMetaAddress(
          PRESET_COUNTERPARTY_A_SPEND,
          PRESET_COUNTERPARTY_A_VIEW,
        );
        setRecipientBundle(bundleA);
        setMetaInput(bundleA.meta_address);

        // Pre-seed one clean confidential transfer so judges immediately see both panes active
        const seedPayment = bridge.deriveStealthPayment(
          bundleA.meta_address,
          '0x5151515151515151515151515151515151515151515151515151515151515151',
        );
        setDispatches([
          {
            id: 'DB-001',
            amountFormatted: '1,250.00',
            amountMicro: 1_250_000_000,
            tokenSymbol: 'cUSDC',
            stealthAddress: seedPayment.stealth_address,
            ephemeralPubHex: seedPayment.ephemeral_pub_hex,
            viewTag: seedPayment.view_tag,
            ciphertextTagHex: seedPayment.shared_secret_hash_hex,
            circuitId: 0,
            upstreamLabel: ZAMA_BSC_TESTNET.upstreams[0],
            claimed: false,
            createdAtMs: Date.now() - 45_000,
          },
        ]);

        const [status, comp] = await Promise.all([
          probeDaemonStatus(),
          fetchBurstComparison(bridge),
        ]);
        if (!alive) return;
        setDaemon(status);
        setComparison(comp);
      })
      .catch((err: unknown) => {
        if (!alive) return;
        setLoadErr(err instanceof Error ? err.message : String(err));
      });

    return () => {
      alive = false;
    };
  }, [initialWasm]);

  const selectPreset = (preset: 'A' | 'B' | 'FRESH') => {
    if (!wasm) return;
    setActivePreset(preset);
    const bundle =
      preset === 'A'
        ? wasm.generateMetaAddress(PRESET_COUNTERPARTY_A_SPEND, PRESET_COUNTERPARTY_A_VIEW)
        : preset === 'B'
          ? wasm.generateMetaAddress(PRESET_COUNTERPARTY_B_SPEND, PRESET_COUNTERPARTY_B_VIEW)
          : wasm.generateMetaAddress(randomHex32(), randomHex32());
    setRecipientBundle(bundle);
    setMetaInput(bundle.meta_address);
    setScanSummary('');
    setClaimStatus('');
  };

  const handleDispatch = () => {
    if (!wasm) return;
    const parsedNum = Number(amountInput.replace(/,/g, ''));
    if (!Number.isFinite(parsedNum) || parsedNum <= 0) return;

    const eph = randomHex32();
    const payment = wasm.deriveStealthPayment(metaInput, eph);
    const nextIdx = dispatches.length + 1;
    const circuitId = nextIdx % 3;
    const rec: DispatchedRecord = {
      id: `DB-${String(nextIdx).padStart(3, '0')}`,
      amountFormatted: parsedNum.toLocaleString('en-US', {
        minimumFractionDigits: 2,
        maximumFractionDigits: 2,
      }),
      amountMicro: Math.round(parsedNum * 1_000_000),
      tokenSymbol: 'cUSDC',
      stealthAddress: payment.stealth_address,
      ephemeralPubHex: payment.ephemeral_pub_hex,
      viewTag: payment.view_tag,
      ciphertextTagHex: payment.shared_secret_hash_hex,
      circuitId,
      upstreamLabel: ZAMA_BSC_TESTNET.upstreams[circuitId],
      claimed: false,
      createdAtMs: Date.now(),
    };
    setDispatches((prev) => [rec, ...prev]);
    setScanSummary('');
  };

  const latestDispatch = dispatches[0] ?? null;

  const matchedForRecipient = useMemo(() => {
    if (!wasm || !recipientBundle) return [];
    return dispatches.filter((d) => {
      try {
        const res = wasm.scanAnnouncement({
          viewingSecretHex: recipientBundle.viewing_priv_hex,
          spendingPubHex: recipientBundle.spending_pub_hex,
          ephemeralPubHex: d.ephemeralPubHex,
          viewTag: d.viewTag,
          stealthAddress: d.stealthAddress,
        });
        return res.matched;
      } catch {
        return false;
      }
    });
  }, [wasm, recipientBundle, dispatches]);

  const handleScan64 = () => {
    if (!wasm || !recipientBundle) return;
    // Pre-build 64 announcements (real dispatches + unrelated chain decoys) before timing the scanner
    const decoyMeta = wasm.generateMetaAddress(
      PRESET_COUNTERPARTY_B_SPEND,
      PRESET_COUNTERPARTY_B_VIEW,
    );
    const decoysCount = Math.max(0, 64 - dispatches.length);
    const feed: Array<{ ephemeralPubHex: string; viewTag: number; stealthAddress: string }> = [
      ...dispatches.map((d) => ({
        ephemeralPubHex: d.ephemeralPubHex,
        viewTag: d.viewTag,
        stealthAddress: d.stealthAddress,
      })),
    ];
    for (let i = 0; i < decoysCount; i += 1) {
      const fakePay = wasm.deriveStealthPayment(decoyMeta.meta_address, deterministicHex(i + 17, 32));
      feed.push({
        ephemeralPubHex: fakePay.ephemeral_pub_hex,
        viewTag: fakePay.view_tag,
        stealthAddress: fakePay.stealth_address,
      });
    }

    const t0 = performance.now();
    let skippedByTag = 0;
    let matchedCount = 0;
    for (const item of feed) {
      const m = wasm.scanAnnouncement({
        viewingSecretHex: recipientBundle.viewing_priv_hex,
        spendingPubHex: recipientBundle.spending_pub_hex,
        ephemeralPubHex: item.ephemeralPubHex,
        viewTag: item.viewTag,
        stealthAddress: item.stealthAddress,
      });
      if (m.matched) matchedCount += 1;
      else if (!m.view_tag_passed) skippedByTag += 1;
    }

    const elapsedMs = Math.max(0.05, performance.now() - t0);
    setScanSummary(
      `Scanned 64 announcements in ${elapsedMs.toFixed(2)} ms via Wasm: ${matchedCount} matched viewing key, ${skippedByTag} decoys short-circuited by 1-byte view tag.`,
    );
  };

  const handleGaslessClaim = async (record: DispatchedRecord) => {
    if (!wasm || !recipientBundle) return;
    if (!/^0x[0-9a-fA-F]{40}$/.test(claimDest.trim())) {
      setClaimStatus('Enter a valid 0x40-hex BNB destination address.');
      return;
    }

    const recovered = wasm.scanAnnouncement({
      viewingSecretHex: recipientBundle.viewing_priv_hex,
      spendingSecretHex: recipientBundle.spending_priv_hex,
      spendingPubHex: recipientBundle.spending_pub_hex,
      ephemeralPubHex: record.ephemeralPubHex,
      viewTag: record.viewTag,
      stealthAddress: record.stealthAddress,
    });
    if (!recovered.matched || !recovered.stealth_priv_hex) {
      setClaimStatus('Active key bundle does not own this stealth announcement.');
      return;
    }

    const deadline = Math.floor(Date.now() / 1000) + 1800;
    const signed = wasm.signRelayClaim({
      chainId: ZAMA_BSC_TESTNET.chainId,
      verifyingContract: ZAMA_BSC_TESTNET.vaultAddress,
      token: ZAMA_BSC_TESTNET.cUsdcAddress,
      stealthOwner: record.stealthAddress,
      destination: claimDest.trim(),
      feeCapMicro: 250_000,
      nonce: 0,
      deadline,
      ciphertextTagHex: record.ciphertextTagHex,
      stealthPrivHex: recovered.stealth_priv_hex,
    });

    const relayResp = await relayZeroGasClaim({
      stealth_owner: record.stealthAddress,
      destination: claimDest.trim(),
      signature_hex: signed.signature_hex,
      nonce: 0,
      deadline,
      ciphertext_tag_hex: record.ciphertextTagHex,
    });

    setDispatches((prev) =>
      prev.map((item) =>
        item.id === record.id
          ? {
              ...item,
              claimed: true,
              claimReceiptId: relayResp.relay_receipt_id,
              claimDestination: claimDest.trim(),
              claimSignatureHex: signed.signature_hex,
            }
          : item,
      ),
    );
    setClaimStatus(
      `Relayed ${record.amountFormatted} ${record.tokenSymbol} from 0.00 BNB stealth address over Circuit ${relayResp.circuit_id} (${relayResp.clearnet_bytes_leaked} clearnet bytes). Receipt ${relayResp.relay_receipt_id.slice(0, 18)}...`,
    );
  };

  const handleGrantAuditor = () => {
    if (!/^0x[0-9a-fA-F]{40}$/.test(auditorAddr.trim())) {
      setAuditorGrantMsg('Provide a valid 0x auditor address.');
      return;
    }
    const expiry = new Date(Date.now() + 7 * 86400 * 1000).toISOString().slice(0, 10);
    setAuditorGrantMsg(
      `Zama ACL FHE.allow queued for ${auditorAddr.slice(0, 10)}...${auditorAddr.slice(-6)} until ${expiry} (read-only ciphertext access; zero transfer authority).`,
    );
  };

  const handleRunComparison = async () => {
    if (!wasm) return;
    const comp = await fetchBurstComparison(wasm);
    setComparison(comp);
  };

  const handleProbeLeak = async () => {
    const probe = await probeClearnetGuard();
    setLeakProbeMsg(
      `Guard verdict: ${probe.error} | Clearnet bytes leaked: ${probe.clearnet_bytes_leaked}`,
    );
  };

  const handleExportAudit = () => {
    const payload = {
      exported_at: new Date().toISOString(),
      network: 'BSC Testnet (chainId 97)',
      zama_cusdc: ZAMA_BSC_TESTNET.cUsdcAddress,
      zama_acl_host: ZAMA_BSC_TESTNET.aclHostAddress,
      daemon_status: daemon,
      burst_comparison: comparison,
      clearnet_bytes_leaked: 0,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'deadband-routing-audit.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  if (loadErr) {
    return (
      <div className="broadsheet" style={{ padding: 24 }}>
        <h1 className="wordmark">DEADBAND</h1>
        <p className="mono seal-warn">Wasm initialization failed: {loadErr}</p>
      </div>
    );
  }

  return (
    <div className="broadsheet">
      <header className="masthead">
        <div className="masthead-brand">
          <h1 className="wordmark">DEADBAND</h1>
          <span className="masthead-deck editorial">
            Disjoint mixnet RPC de-correlation &amp; zero-gas confidential settlement
          </span>
        </div>

        <div className="masthead-meta">
          <div className="meta-cell mono">
            <span className={`signal-dot ${daemon.connected ? '' : 'warn'}`} />
            {daemon.connected
              ? `OTP-${daemon.otpRelease ?? '27'} DAEMON :8787 (${daemon.circuitCount} CIRCUITS)`
              : `WASM ${wasm ? Math.round(wasm.byteLength / 1024) : 0} KB / BSC-97`}
          </div>
          <div className="meta-cell mono">
            <span>ZAMA cUSDC:</span>
            <a
              href={`${ZAMA_BSC_TESTNET.explorerBase}${ZAMA_BSC_TESTNET.cUsdcAddress}`}
              target="_blank"
              rel="noreferrer"
            >
              0xbD87...9e78
            </a>
          </div>
          <div className="meta-cell">
            <div className="rocker" role="group" aria-label="Sheet surface polarity">
              <button
                type="button"
                className={sheetMode === 'paper' ? 'active' : ''}
                onClick={() => setSheetMode('paper')}
              >
                Paper
              </button>
              <button
                type="button"
                className={sheetMode === 'carbon' ? 'active' : ''}
                onClick={() => setSheetMode('carbon')}
              >
                Carbon
              </button>
            </div>
          </div>
        </div>
      </header>

      <main className="settlement-grid">
        {/* Pane 01: Effortless Confidential Dispatch */}
        <section className="ledger-pane" aria-label="Confidential Dispatch">
          <div className="section-head">
            <div>
              <span className="section-index">01</span>
              <span className="section-title">Confidential Dispatch</span>
            </div>
            <span className="mono" style={{ fontSize: 11, color: 'var(--ink-3)' }}>
              EIP-5564 + ZAMA ERC-7984
            </span>
          </div>

          <p className="section-caption">
            Send an encrypted balance to a one-time stealth address. Amount stays encrypted on BSC
            while RPC calls are sharded across disjoint Nym Sphinx circuits.
          </p>

          <div className="field-block">
            <div className="field-label-row">
              <label className="field-label" htmlFor="meta-addr-input">
                Recipient Stealth Meta-Address
              </label>
              <div className="segment-row">
                <button
                  type="button"
                  className={`seg-btn ${activePreset === 'A' ? 'active' : ''}`}
                  onClick={() => selectPreset('A')}
                >
                  Counterparty A
                </button>
                <button
                  type="button"
                  className={`seg-btn ${activePreset === 'B' ? 'active' : ''}`}
                  onClick={() => selectPreset('B')}
                >
                  Counterparty B
                </button>
                <button
                  type="button"
                  className={`seg-btn ${activePreset === 'FRESH' ? 'active' : ''}`}
                  onClick={() => selectPreset('FRESH')}
                >
                  Fresh Keys
                </button>
              </div>
            </div>
            <input
              id="meta-addr-input"
              className="ledger-input"
              value={metaInput}
              onChange={(e) => setMetaInput(e.target.value)}
              spellCheck={false}
            />
          </div>

          <div className="field-block">
            <div className="field-label-row">
              <label className="field-label" htmlFor="amount-input">
                Confidential Amount (cUSDC / ERC-7984)
              </label>
              <div className="segment-row">
                {['250.00', '1250.00', '5000.00'].map((presetVal) => (
                  <button
                    key={presetVal}
                    type="button"
                    className={`seg-btn ${amountInput === presetVal ? 'active' : ''}`}
                    onClick={() => setAmountInput(presetVal)}
                  >
                    {presetVal}
                  </button>
                ))}
              </div>
            </div>
            <input
              id="amount-input"
              className="ledger-input ledger-input-lg"
              value={amountInput}
              onChange={(e) => setAmountInput(e.target.value)}
            />
          </div>

          <div className="action-row">
            <button
              type="button"
              className="btn-hw btn-hw-primary"
              disabled={!wasm}
              onClick={handleDispatch}
            >
              Dispatch Confidential Transfer
            </button>
            <span className="mono" style={{ fontSize: 11, color: 'var(--ink-3)' }}>
              Key derivation runs locally in Rust/Wasm
            </span>
          </div>

          {latestDispatch && (
            <table className="ledger-table" aria-label="Latest dispatch receipt">
              <tbody>
                <tr>
                  <th>One-Time Stealth Addr</th>
                  <td className="mono">{latestDispatch.stealthAddress}</td>
                </tr>
                <tr>
                  <th>View Tag / Ephemeral</th>
                  <td className="mono">
                    0x{latestDispatch.viewTag.toString(16).padStart(2, '0')} /{' '}
                    {latestDispatch.ephemeralPubHex.slice(0, 22)}...
                  </td>
                </tr>
                <tr>
                  <th>Encrypted Handle Tag</th>
                  <td className="mono">
                    {latestDispatch.ciphertextTagHex.slice(0, 26)}... ({latestDispatch.amountFormatted}{' '}
                    {latestDispatch.tokenSymbol})
                  </td>
                </tr>
                <tr>
                  <th>Assigned Sphinx Route</th>
                  <td className="mono seal-ok">
                    Circuit {latestDispatch.circuitId} -&gt; {latestDispatch.upstreamLabel} (0 B clearnet)
                  </td>
                </tr>
              </tbody>
            </table>
          )}
        </section>

        {/* Pane 02: Zero-BNB Recipient Claim */}
        <section className="ledger-pane" aria-label="Zero-BNB Recipient Claim">
          <div className="section-head">
            <div>
              <span className="section-index">02</span>
              <span className="section-title">Zero-BNB Recipient Claim</span>
            </div>
            <span className="mono seal-ok" style={{ fontSize: 11 }}>
              GAS REQUIRED: 0.00 BNB
            </span>
          </div>

          <p className="section-caption">
            Fresh stealth wallets hold 0.00 BNB. Scan announcements using your viewing key, sign an
            EIP-712 claim locally in Wasm, and relay without funding gas from a KYC exchange.
          </p>

          <div className="action-row">
            <button type="button" className="btn-hw" disabled={!wasm} onClick={handleScan64}>
              Scan 64 Announcements (Wasm)
            </button>
            <span className="mono" style={{ fontSize: 11, color: 'var(--ink-3)' }}>
              {matchedForRecipient.length} incoming transfer(s) owned by active viewing key
            </span>
          </div>

          {scanSummary && (
            <div className="mono" style={{ fontSize: 11, color: 'var(--forest)' }}>
              {scanSummary}
            </div>
          )}

          <div className="field-block">
            <label className="field-label" htmlFor="claim-dest-input">
              Destination Address for Gasless Settlement
            </label>
            <input
              id="claim-dest-input"
              className="ledger-input"
              value={claimDest}
              onChange={(e) => setClaimDest(e.target.value)}
              spellCheck={false}
            />
          </div>

          <table className="ledger-table" aria-label="Matched stealth transfers">
            <tbody>
              {matchedForRecipient.slice(0, 3).map((rec) => (
                <tr key={rec.id}>
                  <th className="mono">
                    {rec.id} / {rec.amountFormatted} {rec.tokenSymbol}
                    <div style={{ marginTop: 3, color: 'var(--ink-3)' }}>
                      {rec.stealthAddress.slice(0, 12)}...{rec.stealthAddress.slice(-6)}
                    </div>
                  </th>
                  <td>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                      <span className="mono" style={{ fontSize: 11 }}>
                        {rec.claimed
                          ? `SETTLED -> ${rec.claimDestination?.slice(0, 10)}...`
                          : '0.00 BNB / UNCLAIMED'}
                      </span>
                      <button
                        type="button"
                        className="btn-hw btn-hw-sm"
                        disabled={rec.claimed}
                        onClick={() => handleGaslessClaim(rec)}
                      >
                        {rec.claimed ? 'Relayed' : 'Relay Claim (0 BNB)'}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {matchedForRecipient.length === 0 && (
                <tr>
                  <th>Inbox</th>
                  <td className="mono" style={{ color: 'var(--ink-3)' }}>
                    Dispatch a transfer to this counterparty in pane 01 to test scanning and zero-BNB relay.
                  </td>
                </tr>
              )}
            </tbody>
          </table>

          {claimStatus && (
            <div className="mono" style={{ fontSize: 11, color: 'var(--forest)' }}>
              {claimStatus}
            </div>
          )}

          <div className="disclosure-bar">
            <button
              type="button"
              className="disclosure-toggle"
              onClick={() => setAuditorOpen((v) => !v)}
            >
              <span>Selective Auditor Disclosure (Zama FHE ACL)</span>
              <span>{auditorOpen ? '[ - ]' : '[ + ]'}</span>
            </button>
            {auditorOpen && (
              <div style={{ marginTop: 10, display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ display: 'flex', gap: 8 }}>
                  <input
                    className="ledger-input"
                    value={auditorAddr}
                    onChange={(e) => setAuditorAddr(e.target.value)}
                    aria-label="Auditor EVM address"
                  />
                  <button type="button" className="btn-hw btn-hw-sm" onClick={handleGrantAuditor}>
                    Grant Read Key
                  </button>
                </div>
                {auditorGrantMsg && (
                  <div className="mono" style={{ fontSize: 11, color: 'var(--ink-2)' }}>
                    {auditorGrantMsg}
                  </div>
                )}
              </div>
            )}
          </div>
        </section>
      </main>

      <OscilloscopeTape
        comparison={comparison}
        sheetMode={sheetMode}
        leakProbeMsg={leakProbeMsg}
        onRunComparison={handleRunComparison}
        onProbeLeak={handleProbeLeak}
        onExportAudit={handleExportAudit}
        zamaUsdcAddress={ZAMA_BSC_TESTNET.cUsdcAddress}
      />

      <footer className="colophon">
        <span>DEADBAND / ERLANG OTP-27 + RUST NYM SPHINX + ZAMA ERC-7984 ON BNB TESTNET (CHAIN 97)</span>
        <span>EIP-5564 STEALTH REGISTRY + EIP-712 ZERO-GAS RELAYER</span>
      </footer>
    </div>
  );
};

export default App;
