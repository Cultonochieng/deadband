//! Compact WebAssembly C-ABI bridge exposing EIP-5564 stealth derivation,
//! EIP-712 zero-gas relay signing, and RPC burst linkability scoring directly to the browser.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use deadband_crypto::correlation::{score_rpc_trace, PacketEvent};
use deadband_crypto::eip712::{recover_relay_signer, sign_relay_claim, RelayClaimIntent};
use deadband_crypto::stealth::{
    derive_stealth_payment, generate_key_bundle, scan_and_recover_stealth_key,
};
use serde::{Deserialize, Serialize};

static mut LAST_OUT_LEN: usize = 0;

#[no_mangle]
pub extern "C" fn alloc_buf(len: usize) -> *mut u8 {
    let mut v: Vec<u8> = Vec::with_capacity(len);
    let ptr = v.as_mut_ptr();
    core::mem::forget(v);
    ptr
}

/// # Safety
/// Pointer must have been allocated by `alloc_buf` with the matching capacity.
#[no_mangle]
pub unsafe extern "C" fn free_buf(ptr: *mut u8, cap: usize) {
    if !ptr.is_null() && cap > 0 {
        let _ = Vec::from_raw_parts(ptr, 0, cap);
    }
}

#[no_mangle]
pub extern "C" fn last_out_len() -> usize {
    unsafe { LAST_OUT_LEN }
}

fn write_json_output<T: Serialize>(res: Result<T, &'static str>) -> *mut u8 {
    let json_str = match res {
        Ok(val) => serde_json::to_string(&val).unwrap_or_else(|_| String::from("{\"error\":\"serialize\"}")),
        Err(msg) => format!("{{\"error\":\"{}\"}}", msg),
    };
    let bytes = json_str.into_bytes();
    let len = bytes.len();
    let mut boxed = bytes.into_boxed_slice();
    let ptr = boxed.as_mut_ptr();
    core::mem::forget(boxed);
    unsafe {
        LAST_OUT_LEN = len;
    }
    ptr
}

unsafe fn read_slice<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        core::slice::from_raw_parts(ptr, len)
    }
}

fn decode_fixed<const N: usize>(hex_str: &str) -> Result<[u8; N], &'static str> {
    let raw = hex::decode(hex_str.trim().trim_start_matches("0x")).map_err(|_| "invalid hex")?;
    if raw.len() != N {
        return Err("unexpected byte length");
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

#[derive(Deserialize)]
struct GenMetaReq {
    spending_secret_hex: String,
    viewing_secret_hex: String,
}

#[no_mangle]
pub unsafe extern "C" fn wasm_generate_meta_address(ptr: *const u8, len: usize) -> *mut u8 {
    let input = read_slice(ptr, len);
    let parsed: Result<GenMetaReq, _> = serde_json::from_slice(input);
    let res = match parsed {
        Ok(req) => decode_fixed::<32>(&req.spending_secret_hex).and_then(|s| {
            decode_fixed::<32>(&req.viewing_secret_hex).and_then(|v| generate_key_bundle(&s, &v))
        }),
        Err(_) => Err("invalid json request"),
    };
    write_json_output(res)
}

#[derive(Deserialize)]
struct DeriveReq {
    meta_address: String,
    ephemeral_secret_hex: String,
}

#[no_mangle]
pub unsafe extern "C" fn wasm_derive_stealth_payment(ptr: *const u8, len: usize) -> *mut u8 {
    let input = read_slice(ptr, len);
    let parsed: Result<DeriveReq, _> = serde_json::from_slice(input);
    let res = match parsed {
        Ok(req) => decode_fixed::<32>(&req.ephemeral_secret_hex)
            .and_then(|e| derive_stealth_payment(&req.meta_address, &e)),
        Err(_) => Err("invalid json request"),
    };
    write_json_output(res)
}

#[derive(Deserialize)]
struct ScanReq {
    viewing_secret_hex: String,
    spending_secret_hex: Option<String>,
    spending_pub_hex: String,
    ephemeral_pub_hex: String,
    view_tag: u8,
    stealth_address: String,
}

#[no_mangle]
pub unsafe extern "C" fn wasm_scan_announcement(ptr: *const u8, len: usize) -> *mut u8 {
    let input = read_slice(ptr, len);
    let parsed: Result<ScanReq, _> = serde_json::from_slice(input);
    let res = match parsed {
        Ok(req) => (|| {
            let v_priv = decode_fixed::<32>(&req.viewing_secret_hex)?;
            let s_priv = match req.spending_secret_hex.as_deref() {
                Some(h) if !h.is_empty() => Some(decode_fixed::<32>(h)?),
                _ => None,
            };
            let s_pub = decode_fixed::<33>(&req.spending_pub_hex)?;
            let eph_pub = hex::decode(req.ephemeral_pub_hex.trim().trim_start_matches("0x"))
                .map_err(|_| "invalid ephemeral pubkey hex")?;
            let addr = decode_fixed::<20>(&req.stealth_address)?;
            scan_and_recover_stealth_key(&v_priv, s_priv.as_ref(), &s_pub, &eph_pub, req.view_tag, &addr)
        })(),
        Err(_) => Err("invalid json request"),
    };
    write_json_output(res)
}

#[derive(Deserialize)]
struct SignClaimReq {
    chain_id: u64,
    verifying_contract: String,
    token: String,
    stealth_owner: String,
    destination: String,
    fee_cap_micro: u64,
    nonce: u64,
    deadline: u64,
    ciphertext_tag_hex: String,
    stealth_priv_hex: String,
}

#[no_mangle]
pub unsafe extern "C" fn wasm_sign_relay_claim(ptr: *const u8, len: usize) -> *mut u8 {
    let input = read_slice(ptr, len);
    let parsed: Result<SignClaimReq, _> = serde_json::from_slice(input);
    let res = match parsed {
        Ok(req) => (|| {
            let intent = RelayClaimIntent {
                chain_id: req.chain_id,
                verifying_contract: decode_fixed::<20>(&req.verifying_contract)?,
                token: decode_fixed::<20>(&req.token)?,
                stealth_owner: decode_fixed::<20>(&req.stealth_owner)?,
                destination: decode_fixed::<20>(&req.destination)?,
                fee_cap_micro: req.fee_cap_micro,
                nonce: req.nonce,
                deadline: req.deadline,
                ciphertext_tag: decode_fixed::<32>(&req.ciphertext_tag_hex)?,
            };
            let priv_key = decode_fixed::<32>(&req.stealth_priv_hex)?;
            let signed = sign_relay_claim(&intent, &priv_key)?;
            // Self-verify ECDSA recovery before returning signature to JS
            let sig65 = decode_fixed::<65>(&signed.signature_hex)?;
            let recovered = recover_relay_signer(&intent, &sig65)?;
            if recovered != intent.stealth_owner {
                return Err("self-verification recovery mismatch");
            }
            Ok(signed)
        })(),
        Err(_) => Err("invalid json request"),
    };
    write_json_output(res)
}

#[no_mangle]
pub unsafe extern "C" fn wasm_score_linkability(ptr: *const u8, len: usize) -> *mut u8 {
    let input = read_slice(ptr, len);
    let parsed: Result<Vec<PacketEvent>, _> = serde_json::from_slice(input);
    let res = match parsed {
        Ok(events) => Ok(score_rpc_trace(&events)),
        Err(_) => Err("invalid packet trace json"),
    };
    write_json_output(res)
}
