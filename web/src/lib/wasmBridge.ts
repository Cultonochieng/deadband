import type {
  LinkabilityMetrics,
  PacketEvent,
  SignedRelayClaim,
  StealthKeyBundle,
  StealthPayment,
  StealthScanMatch,
} from '../types';

interface DeadbandWasmExports {
  memory: WebAssembly.Memory;
  alloc_buf: (len: number) => number;
  free_buf: (ptr: number, cap: number) => void;
  last_out_len: () => number;
  wasm_generate_meta_address: (ptr: number, len: number) => number;
  wasm_derive_stealth_payment: (ptr: number, len: number) => number;
  wasm_scan_announcement: (ptr: number, len: number) => number;
  wasm_sign_relay_claim: (ptr: number, len: number) => number;
  wasm_score_linkability: (ptr: number, len: number) => number;
}

const enc = new TextEncoder();
const dec = new TextDecoder();

export function randomHex32(): string {
  const buf = new Uint8Array(32);
  crypto.getRandomValues(buf);
  return '0x' + Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

export class DeadbandWasmBridge {
  private readonly exports: DeadbandWasmExports;
  public readonly byteLength: number;

  private constructor(exports: DeadbandWasmExports, byteLength: number) {
    this.exports = exports;
    this.byteLength = byteLength;
  }

  static async loadFromUrl(url: string): Promise<DeadbandWasmBridge> {
    const resp = await fetch(url);
    if (!resp.ok) {
      throw new Error(`Failed to fetch Wasm kernel: HTTP ${resp.status}`);
    }
    const bytes = await resp.arrayBuffer();
    return DeadbandWasmBridge.loadFromBytes(bytes);
  }

  static async loadFromBytes(bytes: ArrayBuffer | Uint8Array): Promise<DeadbandWasmBridge> {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const bufferCopy = arr.buffer.slice(arr.byteOffset, arr.byteOffset + arr.byteLength) as ArrayBuffer;
    const { instance } = await WebAssembly.instantiate(bufferCopy, {});
    const exports = instance.exports as unknown as DeadbandWasmExports;
    return new DeadbandWasmBridge(exports, arr.byteLength);
  }

  private invoke<T>(fn: (ptr: number, len: number) => number, payload: unknown): T {
    const input = enc.encode(JSON.stringify(payload));
    const inPtr = this.exports.alloc_buf(input.length);
    new Uint8Array(this.exports.memory.buffer, inPtr, input.length).set(input);

    const outPtr = fn(inPtr, input.length);
    const outLen = this.exports.last_out_len();
    const outBytes = new Uint8Array(this.exports.memory.buffer, outPtr, outLen).slice();

    this.exports.free_buf(inPtr, input.length);
    this.exports.free_buf(outPtr, outLen);

    const parsed = JSON.parse(dec.decode(outBytes)) as T & { error?: string };
    if (parsed && typeof parsed === 'object' && 'error' in parsed && parsed.error) {
      throw new Error(String(parsed.error));
    }
    return parsed;
  }

  generateMetaAddress(spendingSecretHex: string, viewingSecretHex: string): StealthKeyBundle {
    return this.invoke<StealthKeyBundle>(this.exports.wasm_generate_meta_address, {
      spending_secret_hex: spendingSecretHex,
      viewing_secret_hex: viewingSecretHex,
    });
  }

  deriveStealthPayment(metaAddress: string, ephemeralSecretHex: string): StealthPayment {
    return this.invoke<StealthPayment>(this.exports.wasm_derive_stealth_payment, {
      meta_address: metaAddress,
      ephemeral_secret_hex: ephemeralSecretHex,
    });
  }

  scanAnnouncement(params: {
    viewingSecretHex: string;
    spendingSecretHex?: string;
    spendingPubHex: string;
    ephemeralPubHex: string;
    viewTag: number;
    stealthAddress: string;
  }): StealthScanMatch {
    return this.invoke<StealthScanMatch>(this.exports.wasm_scan_announcement, {
      viewing_secret_hex: params.viewingSecretHex,
      spending_secret_hex: params.spendingSecretHex ?? null,
      spending_pub_hex: params.spendingPubHex,
      ephemeral_pub_hex: params.ephemeralPubHex,
      view_tag: params.viewTag,
      stealth_address: params.stealthAddress,
    });
  }

  signRelayClaim(params: {
    chainId: number;
    verifyingContract: string;
    token: string;
    stealthOwner: string;
    destination: string;
    feeCapMicro: number;
    nonce: number;
    deadline: number;
    ciphertextTagHex: string;
    stealthPrivHex: string;
  }): SignedRelayClaim {
    return this.invoke<SignedRelayClaim>(this.exports.wasm_sign_relay_claim, {
      chain_id: params.chainId,
      verifying_contract: params.verifyingContract,
      token: params.token,
      stealth_owner: params.stealthOwner,
      destination: params.destination,
      fee_cap_micro: params.feeCapMicro,
      nonce: params.nonce,
      deadline: params.deadline,
      ciphertext_tag_hex: params.ciphertextTagHex,
      stealth_priv_hex: params.stealthPrivHex,
    });
  }

  scoreLinkability(events: PacketEvent[]): LinkabilityMetrics {
    return this.invoke<LinkabilityMetrics>(this.exports.wasm_score_linkability, events);
  }
}
