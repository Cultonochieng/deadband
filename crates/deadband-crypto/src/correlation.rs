//! Statistical JSON-RPC exit-node correlation and multi-address linkability auditor.
//!
//! Models an adversary observing requests at BSC RPC exit providers:
//! 1. Circuit & RPC Sharing Penalty: if two distinct user addresses ever hit the same
//!    (circuit_id, upstream_rpc_id), the exit RPC correlates them directly.
//! 2. Temporal Burst Clustering: measures whether read queries and raw transaction
//!    broadcasts arrive inside tight sub-second correlation windows without cover traffic.
//! 3. Clearnet Leak Penalty: any packet sent outside the mixnet immediately sets linkability to 1.0.

use alloc::collections::BTreeMap;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RpcKind {
    ReadState,
    BroadcastTx,
    CoverChaff,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketEvent {
    pub timestamp_ms: u64,
    pub circuit_id: u16,
    pub upstream_rpc_id: u16,
    /// Hashed / quantized address slot identifier (0 for cover chaff).
    pub address_group: u16,
    pub kind: RpcKind,
    pub leaked_clearnet: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkabilityReport {
    pub total_packets: usize,
    pub real_packets: usize,
    pub cover_packets: usize,
    pub clearnet_leaks: usize,
    pub distinct_addresses: usize,
    pub distinct_circuits_used: usize,
    pub circuit_isolation_score: f64,
    pub temporal_burst_score: f64,
    pub read_write_coupling_score: f64,
    pub cover_ratio: f64,
    /// Composite adversary exit-node linkability in [0.0, 1.0]. Lower is stronger privacy.
    pub linkability_score: f64,
}

fn clamp01(x: f64) -> f64 {
    if x < 0.0 {
        0.0
    } else if x > 1.0 {
        1.0
    } else {
        x
    }
}

/// Score an observed JSON-RPC trace for exit-node linkability and burst correlation.
pub fn score_rpc_trace(events: &[PacketEvent]) -> LinkabilityReport {
    if events.is_empty() {
        return LinkabilityReport {
            total_packets: 0,
            real_packets: 0,
            cover_packets: 0,
            clearnet_leaks: 0,
            distinct_addresses: 0,
            distinct_circuits_used: 0,
            circuit_isolation_score: 1.0,
            temporal_burst_score: 0.0,
            read_write_coupling_score: 0.0,
            cover_ratio: 0.0,
            linkability_score: 0.0,
        };
    }

    let mut sorted: Vec<&PacketEvent> = events.iter().collect();
    sorted.sort_by_key(|e| e.timestamp_ms);

    let total_packets = sorted.len();
    let clearnet_leaks = sorted.iter().filter(|e| e.leaked_clearnet).count();
    let cover_packets = sorted.iter().filter(|e| e.kind == RpcKind::CoverChaff).count();
    let real_packets = total_packets - cover_packets;

    // 1. Disjoint circuit & upstream RPC isolation across distinct addresses
    let mut addr_to_endpoints: BTreeMap<u16, BTreeSet<(u16, u16)>> = BTreeMap::new();
    let mut endpoint_to_addrs: BTreeMap<(u16, u16), BTreeSet<u16>> = BTreeMap::new();
    let mut circuits_used: BTreeSet<u16> = BTreeSet::new();

    for ev in &sorted {
        circuits_used.insert(ev.circuit_id);
        if ev.kind == RpcKind::CoverChaff || ev.address_group == 0 {
            continue;
        }
        let ep = (ev.circuit_id, ev.upstream_rpc_id);
        addr_to_endpoints.entry(ev.address_group).or_default().insert(ep);
        endpoint_to_addrs.entry(ep).or_default().insert(ev.address_group);
    }

    let distinct_addresses = addr_to_endpoints.len();
    let shared_addr_pairs = if distinct_addresses >= 2 {
        let mut linked_pairs: BTreeSet<(u16, u16)> = BTreeSet::new();
        for addrs in endpoint_to_addrs.values() {
            let list: Vec<u16> = addrs.iter().copied().collect();
            for i in 0..list.len() {
                for j in (i + 1)..list.len() {
                    linked_pairs.insert((list[i], list[j]));
                }
            }
        }
        let max_pairs = (distinct_addresses * (distinct_addresses - 1)) / 2;
        linked_pairs.len() as f64 / max_pairs as f64
    } else {
        0.0
    };
    let circuit_isolation_score = clamp01(1.0 - shared_addr_pairs);

    // 2. Temporal burst clustering on real traffic (sub-500 ms inter-arrival density)
    let real_times: Vec<u64> = sorted
        .iter()
        .filter(|e| e.kind != RpcKind::CoverChaff)
        .map(|e| e.timestamp_ms)
        .collect();
    let temporal_burst_score = if real_times.len() >= 2 {
        let mut tight_gaps = 0usize;
        let mut total_gaps = 0usize;
        for w in real_times.windows(2) {
            total_gaps += 1;
            let dt = w[1].saturating_sub(w[0]);
            if dt <= 250 {
                tight_gaps += 1;
            }
        }
        clamp01(tight_gaps as f64 / total_gaps as f64)
    } else {
        0.0
    };

    // 3. Read-to-Broadcast coupling on the same (circuit_id, upstream_rpc_id) within 1,500 ms
    let broadcasts: Vec<&PacketEvent> = sorted
        .iter()
        .copied()
        .filter(|e| e.kind == RpcKind::BroadcastTx)
        .collect();
    let read_write_coupling_score = if broadcasts.is_empty() {
        0.0
    } else {
        let mut coupled = 0usize;
        for tx in &broadcasts {
            let has_nearby_read = sorted.iter().any(|r| {
                r.kind == RpcKind::ReadState
                    && r.circuit_id == tx.circuit_id
                    && r.upstream_rpc_id == tx.upstream_rpc_id
                    && tx.timestamp_ms >= r.timestamp_ms
                    && (tx.timestamp_ms - r.timestamp_ms) <= 1_500
            });
            if has_nearby_read {
                coupled += 1;
            }
        }
        clamp01(coupled as f64 / broadcasts.len() as f64)
    };

    let cover_ratio = if total_packets > 0 {
        cover_packets as f64 / total_packets as f64
    } else {
        0.0
    };

    // Cover-chaff damping factor: sustained stationary cover traffic hides sparse real events
    let cover_damping = 1.0 - clamp01(cover_ratio * 0.75);

    let linkability_score = if clearnet_leaks > 0 {
        1.0
    } else {
        let raw = 0.48 * (1.0 - circuit_isolation_score)
            + 0.27 * temporal_burst_score * cover_damping
            + 0.25 * read_write_coupling_score;
        clamp01(raw)
    };

    LinkabilityReport {
        total_packets,
        real_packets,
        cover_packets,
        clearnet_leaks,
        distinct_addresses,
        distinct_circuits_used: circuits_used.len(),
        circuit_isolation_score,
        temporal_burst_score,
        read_write_coupling_score,
        cover_ratio,
        linkability_score,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn naive_single_circuit_wallet_burst_scores_exposed() {
        // Simulates MetaMask / single mix-fetch proxy blasting 10 calls in 320 ms across 2 addresses
        let mut events = Vec::new();
        for i in 0..8u64 {
            events.push(PacketEvent {
                timestamp_ms: i * 35,
                circuit_id: 0,
                upstream_rpc_id: 0,
                address_group: if i % 2 == 0 { 1 } else { 2 },
                kind: RpcKind::ReadState,
                leaked_clearnet: false,
            });
        }
        events.push(PacketEvent {
            timestamp_ms: 320,
            circuit_id: 0,
            upstream_rpc_id: 0,
            address_group: 2,
            kind: RpcKind::BroadcastTx,
            leaked_clearnet: false,
        });

        let report = score_rpc_trace(&events);
        assert_eq!(report.circuit_isolation_score, 0.0);
        assert!(report.linkability_score >= 0.92, "got {}", report.linkability_score);
    }

    #[test]
    fn deadband_disjoint_poisson_schedule_collapses_linkability() {
        let events = alloc::vec![
            PacketEvent { timestamp_ms: 0, circuit_id: 0, upstream_rpc_id: 0, address_group: 1, kind: RpcKind::ReadState, leaked_clearnet: false },
            PacketEvent { timestamp_ms: 420, circuit_id: 1, upstream_rpc_id: 1, address_group: 0, kind: RpcKind::CoverChaff, leaked_clearnet: false },
            PacketEvent { timestamp_ms: 910, circuit_id: 1, upstream_rpc_id: 1, address_group: 2, kind: RpcKind::ReadState, leaked_clearnet: false },
            PacketEvent { timestamp_ms: 1450, circuit_id: 2, upstream_rpc_id: 2, address_group: 0, kind: RpcKind::CoverChaff, leaked_clearnet: false },
            PacketEvent { timestamp_ms: 2100, circuit_id: 0, upstream_rpc_id: 0, address_group: 0, kind: RpcKind::CoverChaff, leaked_clearnet: false },
            PacketEvent { timestamp_ms: 2850, circuit_id: 2, upstream_rpc_id: 2, address_group: 3, kind: RpcKind::BroadcastTx, leaked_clearnet: false },
            PacketEvent { timestamp_ms: 3400, circuit_id: 1, upstream_rpc_id: 1, address_group: 0, kind: RpcKind::CoverChaff, leaked_clearnet: false },
        ];

        let report = score_rpc_trace(&events);
        assert_eq!(report.clearnet_leaks, 0);
        assert_eq!(report.circuit_isolation_score, 1.0);
        assert_eq!(report.read_write_coupling_score, 0.0);
        assert!(report.linkability_score <= 0.05, "got {}", report.linkability_score);
    }

    #[test]
    fn single_clearnet_leak_forces_maximum_linkability() {
        let events = alloc::vec![
            PacketEvent { timestamp_ms: 0, circuit_id: 0, upstream_rpc_id: 0, address_group: 1, kind: RpcKind::ReadState, leaked_clearnet: false },
            PacketEvent { timestamp_ms: 1200, circuit_id: 1, upstream_rpc_id: 1, address_group: 2, kind: RpcKind::ReadState, leaked_clearnet: true },
        ];
        let report = score_rpc_trace(&events);
        assert_eq!(report.clearnet_leaks, 1);
        assert_eq!(report.linkability_score, 1.0);
    }

    #[test]
    fn shared_circuit_across_two_addresses_penalizes_isolation() {
        let events = alloc::vec![
            PacketEvent { timestamp_ms: 0, circuit_id: 0, upstream_rpc_id: 0, address_group: 1, kind: RpcKind::ReadState, leaked_clearnet: false },
            PacketEvent { timestamp_ms: 2500, circuit_id: 0, upstream_rpc_id: 0, address_group: 2, kind: RpcKind::ReadState, leaked_clearnet: false },
        ];
        let report = score_rpc_trace(&events);
        assert_eq!(report.circuit_isolation_score, 0.0);
        assert!(report.linkability_score >= 0.48);
    }

    #[test]
    fn empty_trace_returns_zeroed_report() {
        let report = score_rpc_trace(&[]);
        assert_eq!(report.total_packets, 0);
        assert_eq!(report.linkability_score, 0.0);
    }

    #[test]
    fn read_and_broadcast_on_same_circuit_triggers_coupling_penalty() {
        let events = alloc::vec![
            PacketEvent { timestamp_ms: 1000, circuit_id: 2, upstream_rpc_id: 2, address_group: 1, kind: RpcKind::ReadState, leaked_clearnet: false },
            PacketEvent { timestamp_ms: 1800, circuit_id: 2, upstream_rpc_id: 2, address_group: 1, kind: RpcKind::BroadcastTx, leaked_clearnet: false },
        ];
        let report = score_rpc_trace(&events);
        assert_eq!(report.read_write_coupling_score, 1.0);
        assert!(report.linkability_score >= 0.25);
    }

    #[test]
    fn unsorted_events_produce_identical_linkability_score() {
        let ordered = alloc::vec![
            PacketEvent { timestamp_ms: 100, circuit_id: 0, upstream_rpc_id: 0, address_group: 1, kind: RpcKind::ReadState, leaked_clearnet: false },
            PacketEvent { timestamp_ms: 150, circuit_id: 0, upstream_rpc_id: 0, address_group: 2, kind: RpcKind::ReadState, leaked_clearnet: false },
            PacketEvent { timestamp_ms: 210, circuit_id: 0, upstream_rpc_id: 0, address_group: 2, kind: RpcKind::BroadcastTx, leaked_clearnet: false },
        ];
        let reversed = alloc::vec![ordered[2].clone(), ordered[0].clone(), ordered[1].clone()];
        assert_eq!(
            score_rpc_trace(&ordered).linkability_score,
            score_rpc_trace(&reversed).linkability_score
        );
    }

    #[test]
    fn cover_chaff_reduces_burst_visibility_without_affecting_isolation() {
        let sparse = alloc::vec![
            PacketEvent { timestamp_ms: 0, circuit_id: 0, upstream_rpc_id: 0, address_group: 1, kind: RpcKind::ReadState, leaked_clearnet: false },
            PacketEvent { timestamp_ms: 120, circuit_id: 1, upstream_rpc_id: 1, address_group: 2, kind: RpcKind::ReadState, leaked_clearnet: false },
        ];
        let mut padded = sparse.clone();
        for i in 1..=6u64 {
            padded.push(PacketEvent {
                timestamp_ms: i * 500,
                circuit_id: (i % 3) as u16,
                upstream_rpc_id: (i % 3) as u16,
                address_group: 0,
                kind: RpcKind::CoverChaff,
                leaked_clearnet: false,
            });
        }
        assert!(score_rpc_trace(&padded).linkability_score < score_rpc_trace(&sparse).linkability_score);
    }
}
