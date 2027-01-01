#!/usr/bin/env python3
"""Verify live Nym Mainnet 3-hop Sphinx client handshake via deadband-nym-port {packet, 4} stdio."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path("/home/culton/Projects/deadband")
PORT_BIN = (
    ROOT / "target" / "release" / "deadband-nym-port"
    if (ROOT / "target" / "release" / "deadband-nym-port").is_file()
    else ROOT / "target" / "debug" / "deadband-nym-port"
)
OUT_PROOF = ROOT / "docs" / "live_nym_proof.json"


def send_frame(proc: subprocess.Popen[bytes], obj: dict) -> dict:
    assert proc.stdin is not None and proc.stdout is not None
    raw = json.dumps(obj).encode("utf-8")
    proc.stdin.write(struct.pack(">I", len(raw)) + raw)
    proc.stdin.flush()
    hdr = proc.stdout.read(4)
    if len(hdr) != 4:
        raise RuntimeError("EOF reading {packet, 4} header from deadband-nym-port")
    (length,) = struct.unpack(">I", hdr)
    body = proc.stdout.read(length)
    if len(body) != length:
        raise RuntimeError("Truncated frame from deadband-nym-port")
    return json.loads(body.decode("utf-8"))


def main() -> None:
    if not PORT_BIN.is_file():
        raise FileNotFoundError(f"Missing native Rust port binary: {PORT_BIN}")

    proc = subprocess.Popen(
        [str(PORT_BIN), "--circuit-id", "0", "--mode", "live-nym"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        ping = send_frame(proc, {"id": 1, "cmd": "ping"})
        routed = send_frame(
            proc,
            {
                "id": 2,
                "cmd": "route_rpc",
                "circuit_id": 0,
                "upstream": "https://bsc-testnet-rpc.publicnode.com",
                "payload": {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []},
                "allow_clearnet": False,
            },
        )
        leak_probe = send_frame(
            proc,
            {
                "id": 3,
                "cmd": "probe_clearnet_leak",
                "upstream": "https://bsc-testnet-rpc.publicnode.com",
                "allow_clearnet": False,
            },
        )
        try:
            assert proc.stdin is not None
            raw = json.dumps({"id": 4, "cmd": "shutdown"}).encode("utf-8")
            proc.stdin.write(struct.pack(">I", len(raw)) + raw)
            proc.stdin.flush()
        except Exception:
            pass
    finally:
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()

    proof = {
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "binary": "target/release/deadband-nym-port",
        "mode": "live-nym",
        "ping": ping,
        "sphinx_routed_rpc": routed,
        "clearnet_leak_probe": leak_probe,
    }
    OUT_PROOF.write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote live Nym proof to {OUT_PROOF}")
    print("transport:", ping.get("transport"))
    print("nym_address:", ping.get("nym_address"))
    print("clearnet_bytes_leaked:", routed.get("clearnet_bytes_leaked"), leak_probe.get("clearnet_bytes_leaked"))
    if ping.get("transport") != "nym-sdk-1.21-live-sphinx":
        raise RuntimeError(f"Expected live Nym Sphinx handshake, got {ping.get('transport')}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
