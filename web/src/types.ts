export interface StealthKeyBundle {
  spending_priv_hex: string;
  viewing_priv_hex: string;
  spending_pub_hex: string;
  viewing_pub_hex: string;
  meta_address: string;
}

export interface StealthPayment {
  scheme_id: number;
  stealth_address: string;
  ephemeral_pub_hex: string;
  view_tag: number;
  shared_secret_hash_hex: string;
}

export interface StealthScanMatch {
  matched: boolean;
  view_tag_passed: boolean;
  stealth_address: string | null;
  stealth_priv_hex: string | null;
}

export interface SignedRelayClaim {
  digest_hex: string;
  domain_separator_hex: string;
  struct_hash_hex: string;
  signature_hex: string;
  r_hex: string;
  s_hex: string;
  v: number;
  signer_address: string;
}

export type RpcKind = 'ReadState' | 'BroadcastTx' | 'CoverChaff';

export interface PacketEvent {
  timestamp_ms: number;
  circuit_id: number;
  upstream_rpc_id: number;
  address_group: number;
  kind: RpcKind;
  method?: string;
  leaked_clearnet: boolean;
}

export interface LinkabilityMetrics {
  total_packets: number;
  real_packets: number;
  cover_packets: number;
  clearnet_leaks: number;
  distinct_circuits?: number;
  distinct_circuits_used?: number;
  circuit_isolation_score: number;
  temporal_burst_score: number;
  read_write_coupling_score: number;
  linkability_score: number;
}

export interface BurstComparison {
  naive_wallet: {
    events: PacketEvent[];
    metrics: LinkabilityMetrics;
  };
  deadband_engine: {
    events: PacketEvent[];
    metrics: LinkabilityMetrics;
  };
  linkability_reduction_pct: number;
}

export interface DispatchedRecord {
  id: string;
  amountFormatted: string;
  amountMicro: number;
  tokenSymbol: string;
  stealthAddress: string;
  ephemeralPubHex: string;
  viewTag: number;
  ciphertextTagHex: string;
  circuitId: number;
  upstreamLabel: string;
  claimed: boolean;
  claimReceiptId?: string;
  claimDestination?: string;
  claimSignatureHex?: string;
  createdAtMs: number;
}

export interface DaemonStatus {
  connected: boolean;
  mode: string;
  otpRelease?: string;
  circuitCount: number;
  clearnetLeaks: number;
  clearnetBlocked: number;
  failovers: number;
  sphinxPackets: number;
}
