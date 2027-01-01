#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod correlation;
pub mod eip712;
pub mod stealth;

use sha3::{Digest, Keccak256};

/// Compute Keccak-256 digest of an arbitrary byte slice.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&out);
    buf
}

/// Convert an uncompressed secp256k1 public key (65 bytes, 0x04 prefix) to a 20-byte EVM address.
pub fn uncompressed_pubkey_to_evm_address(uncompressed: &[u8]) -> Result<[u8; 20], &'static str> {
    if uncompressed.len() != 65 || uncompressed[0] != 0x04 {
        return Err("invalid uncompressed secp256k1 public key");
    }
    let digest = keccak256(&uncompressed[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&digest[12..32]);
    Ok(addr)
}
