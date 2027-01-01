import React, { useEffect, useRef } from 'react';
import type { BurstComparison } from '../types';

interface Props {
  comparison: BurstComparison | null;
  sheetMode: 'paper' | 'carbon';
  leakProbeMsg: string;
  onRunComparison: () => void;
  onProbeLeak: () => void;
  onExportAudit: () => void;
  zamaUsdcAddress: string;
}

export const OscilloscopeTape: React.FC<Props> = ({
  comparison,
  sheetMode,
  leakProbeMsg,
  onRunComparison,
  onProbeLeak,
  onExportAudit,
  zamaUsdcAddress,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || !comparison) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const dpr = Math.max(2, window.devicePixelRatio || 1);
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(760, rect.width || 1100);
    const h = Math.max(220, rect.height || 236);
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }

    const isCarbon = sheetMode === 'carbon';
    const bg = isCarbon ? '#181816' : '#ebe6dc';
    const ink = isCarbon ? '#f4f1ea' : '#111110';
    const inkMuted = isCarbon ? '#8c877c' : '#746f66';
    const rule = isCarbon ? 'rgba(244,241,234,0.14)' : 'rgba(17,17,16,0.14)';
    const vermilion = isCarbon ? '#e85527' : '#d94318';
    const forest = isCarbon ? '#55b982' : '#1b5e3a';

    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, w, h);

    const padL = 136;
    const padR = 24;
    const plotW = w - padL - padR;

    // Subtle vertical time grid (0s to 6.5s)
    const maxSpanMs = 6500;
    ctx.strokeStyle = rule;
    ctx.lineWidth = 1;
    ctx.font = '500 10px "JetBrains Mono", monospace';
    ctx.fillStyle = inkMuted;
    ctx.textAlign = 'center';
    for (let s = 0; s <= 6; s += 1) {
      const x = padL + ((s * 1000) / maxSpanMs) * plotW;
      ctx.beginPath();
      ctx.moveTo(x, 14);
      ctx.lineTo(x, h - 22);
      ctx.stroke();
      ctx.fillText(`+${s}.0s`, x, h - 7);
    }

    // Horizontal divider between Naive trace (top) and Deadband 3-circuit lanes (bottom)
    const splitY = 82;
    ctx.strokeStyle = ink;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(0, splitY);
    ctx.lineTo(w, splitY);
    ctx.stroke();

    // Left track labels
    ctx.textAlign = 'left';
    ctx.fillStyle = vermilion;
    ctx.font = '600 10px "JetBrains Mono", monospace';
    ctx.fillText('STANDARD WALLET', 14, 34);
    ctx.fillStyle = inkMuted;
    ctx.font = '400 10px "JetBrains Mono", monospace';
    ctx.fillText('1 IP / 340ms burst', 14, 50);
    ctx.fillText(
      `L = ${comparison.naive_wallet.metrics.linkability_score.toFixed(2)} EXPOSED`,
      14,
      66,
    );

    const laneYs = [114, 152, 190];
    const laneNames = ['CIRCUIT 0 / RPC A', 'CIRCUIT 1 / RPC B', 'CIRCUIT 2 / RPC C'];
    for (let i = 0; i < 3; i += 1) {
      const ly = laneYs[i];
      ctx.strokeStyle = rule;
      ctx.beginPath();
      ctx.moveTo(padL, ly);
      ctx.lineTo(w - padR, ly);
      ctx.stroke();

      ctx.fillStyle = ink;
      ctx.font = '500 10px "JetBrains Mono", monospace';
      ctx.fillText(laneNames[i], 14, ly + 3);
    }

    // Baseline line for top trace
    const naiveY = 54;
    ctx.strokeStyle = rule;
    ctx.beginPath();
    ctx.moveTo(padL, naiveY);
    ctx.lineTo(w - padR, naiveY);
    ctx.stroke();

    // Plot Naive Wallet Correlated Burst (clustered inside first 340ms)
    const naiveBase = comparison.naive_wallet.events[0]?.timestamp_ms ?? 0;
    // Highlight tight 340ms leak window
    const burstEndX = padL + (360 / maxSpanMs) * plotW;
    ctx.fillStyle = isCarbon ? 'rgba(232, 85, 39, 0.16)' : 'rgba(217, 67, 24, 0.12)';
    ctx.fillRect(padL, 20, Math.max(24, burstEndX - padL), 52);

    for (const ev of comparison.naive_wallet.events) {
      const dt = Math.max(0, ev.timestamp_ms - naiveBase);
      const x = padL + Math.min(1, dt / maxSpanMs) * plotW;
      const spikeH = ev.kind === 'BroadcastTx' ? 30 : 20;
      ctx.strokeStyle = vermilion;
      ctx.lineWidth = ev.kind === 'BroadcastTx' ? 2.5 : 1.5;
      ctx.beginPath();
      ctx.moveTo(x, naiveY);
      ctx.lineTo(x, naiveY - spikeH);
      ctx.stroke();
    }

    // Annotation to right of burst window
    ctx.fillStyle = vermilion;
    ctx.font = '500 10px "JetBrains Mono", monospace';
    ctx.fillText(
      '14 RPC calls + raw tx broadcast exit 1 node in 340 ms -> addresses correlated',
      burstEndX + 12,
      48,
    );

    // Plot Deadband Disjoint 3-Circuit Poisson + Cover Chaff Stream
    const dbBase = comparison.deadband_engine.events[0]?.timestamp_ms ?? 0;
    for (const ev of comparison.deadband_engine.events) {
      const dt = Math.max(0, ev.timestamp_ms - dbBase);
      const x = padL + Math.min(1, dt / maxSpanMs) * plotW;
      const ly = laneYs[ev.circuit_id % 3];

      if (ev.kind === 'CoverChaff') {
        // Hollow architectural tick for Poisson cover chaff (2413-byte Sphinx packet)
        ctx.strokeStyle = inkMuted;
        ctx.lineWidth = 1.25;
        ctx.strokeRect(x - 3.5, ly - 3.5, 7, 7);
      } else if (ev.kind === 'BroadcastTx') {
        // Solid forest diamond for decoupled zero-gas broadcast
        ctx.fillStyle = forest;
        ctx.beginPath();
        ctx.moveTo(x, ly - 7);
        ctx.lineTo(x + 7, ly);
        ctx.lineTo(x, ly + 7);
        ctx.lineTo(x - 7, ly);
        ctx.closePath();
        ctx.fill();
        ctx.font = '600 10px "JetBrains Mono", monospace';
        ctx.fillText('RELAY TX (2413B)', x + 11, ly + 3);
      } else {
        // Solid ink square for isolated address read query
        ctx.fillStyle = ink;
        ctx.fillRect(x - 4, ly - 4, 8, 8);
        ctx.fillStyle = inkMuted;
        ctx.font = '400 9px "JetBrains Mono", monospace';
        ctx.fillText(`ADDR ${ev.address_group}`, x + 8, ly - 6);
      }
    }

    // Legend top-right inside lower region
    ctx.textAlign = 'right';
    ctx.fillStyle = forest;
    ctx.font = '600 10px "JetBrains Mono", monospace';
    ctx.fillText(
      `DEADBAND: L = ${comparison.deadband_engine.metrics.linkability_score.toFixed(2)} UNLINKABLE  |  SOLID = REAL RPC  |  HOLLOW = COVER CHAFF`,
      w - padR,
      98,
    );

    ctx.restore();
  }, [comparison, sheetMode]);

  const naiveL = comparison?.naive_wallet.metrics.linkability_score ?? 0.96;
  const dbL = comparison?.deadband_engine.metrics.linkability_score ?? 0.0;
  const reduction = comparison?.linkability_reduction_pct ?? 100;

  return (
    <section className="oscilloscope-band" aria-label="Signal De-Correlation Oscilloscope">
      <div className="section-head">
        <div>
          <span className="section-index">03</span>
          <span className="section-title">Exit-Node De-Correlation Oscilloscope &amp; Routing Tape</span>
        </div>
        <div className="action-row">
          <button type="button" className="btn-hw btn-hw-sm" onClick={onRunComparison}>
            Run Live Burst Comparison
          </button>
          <button type="button" className="btn-hw btn-hw-sm" onClick={onProbeLeak}>
            Probe Clearnet Guard
          </button>
          <button type="button" className="btn-hw btn-hw-sm" onClick={onExportAudit}>
            Export Routing Audit JSON
          </button>
        </div>
      </div>

      <div className="osc-canvas-frame">
        <canvas ref={canvasRef} aria-label="Dual-trace RPC timing correlation oscilloscope" />
      </div>

      {leakProbeMsg && (
        <div className="mono" style={{ fontSize: 11, color: 'var(--forest)' }}>
          {leakProbeMsg}
        </div>
      )}

      <div className="metric-strip">
        <div className="strip-cell">
          <div className="strip-k">Exit-Node Linkability</div>
          <div className="strip-v">
            {naiveL.toFixed(2)} -&gt; {dbL.toFixed(2)}
          </div>
          <div className="strip-sub">-{reduction.toFixed(1)}% adversary correlation drop</div>
        </div>
        <div className="strip-cell">
          <div className="strip-k">Clearnet Leak Audit</div>
          <div className="strip-v seal-ok">0 BYTES</div>
          <div className="strip-sub">Fail-closed 2,413-byte Sphinx framing</div>
        </div>
        <div className="strip-cell">
          <div className="strip-k">EIP-5564 View-Tag Filter</div>
          <div className="strip-v">99.6%</div>
          <div className="strip-sub">255/256 decoy announcements skipped in Wasm</div>
        </div>
        <div className="strip-cell">
          <div className="strip-k">Zama BSC-97 Confidential USDC</div>
          <div className="strip-v">
            {zamaUsdcAddress.slice(0, 6)}...{zamaUsdcAddress.slice(-4)}
          </div>
          <div className="strip-sub">ERC-7984 encrypted balances + ACL view keys</div>
        </div>
      </div>
    </section>
  );
};
