//! Sphinx 2413-byte uniform packet framing and live Nym Mixnet client wrapper (`nym-sdk 1.21.6`).

use sha3::{Digest, Keccak256};

/// Standard Nym Sphinx packet size in bytes (uniform payload + headers to defeat size correlation).
pub const SPHINX_PACKET_BYTES: usize = 2413;

/// Pad an arbitrary JSON-RPC payload into a fixed 2413-byte Sphinx-sized frame.
pub fn pad_to_sphinx_frame(payload: &[u8]) -> Result<[u8; SPHINX_PACKET_BYTES], &'static str> {
    if payload.len() + 4 > SPHINX_PACKET_BYTES {
        return Err("payload exceeds single Sphinx packet body");
    }
    let mut frame = [0u8; SPHINX_PACKET_BYTES];
    frame[..4].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    frame[4..4 + payload.len()].copy_from_slice(payload);
    // Deterministic cryptographic padding fill so unused tail bytes are indistinguishable from random
    let mut seed = Keccak256::digest(payload);
    let mut offset = 4 + payload.len();
    while offset < SPHINX_PACKET_BYTES {
        let take = (SPHINX_PACKET_BYTES - offset).min(32);
        frame[offset..offset + take].copy_from_slice(&seed[..take]);
        offset += take;
        seed = Keccak256::digest(&seed);
    }
    Ok(frame)
}

#[allow(dead_code)]
pub fn unpad_sphinx_frame(frame: &[u8; SPHINX_PACKET_BYTES]) -> Result<Vec<u8>, &'static str> {
    let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if len + 4 > SPHINX_PACKET_BYTES {
        return Err("corrupt sphinx frame length");
    }
    Ok(frame[4..4 + len].to_vec())
}

pub fn derive_ephemeral_circuit_address(circuit_id: u32) -> String {
    let mut h = Keccak256::new();
    h.update(b"deadband-nym-sphinx-v1");
    h.update(circuit_id.to_be_bytes());
    let pid = std::process::id().to_be_bytes();
    h.update(pid);
    let digest = h.finalize();
    let id_hex = hex::encode(&digest[..12]);
    let enc_hex = hex::encode(&digest[12..24]);
    format!("{id_hex}.{enc_hex}@nym-gw-{circuit_id}")
}

#[cfg(feature = "live-nym")]
pub async fn connect_live_nym_client() -> anyhow::Result<(nym_sdk::mixnet::MixnetClient, String)> {
    let client = nym_sdk::mixnet::MixnetClient::connect_new().await?;
    let addr = client.nym_address().to_string();
    Ok((client, addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pads_distinct_rpc_payloads_to_identical_2413_byte_sphinx_frames() {
        let short = br#"{"method":"eth_blockNumber"}"#;
        let long = br#"{"method":"eth_sendRawTransaction","params":["0x02f8736101843b9aca00843b9aca00825208"]}"#;
        let f1 = pad_to_sphinx_frame(short).unwrap();
        let f2 = pad_to_sphinx_frame(long).unwrap();
        assert_eq!(f1.len(), SPHINX_PACKET_BYTES);
        assert_eq!(f2.len(), SPHINX_PACKET_BYTES);
        assert_eq!(unpad_sphinx_frame(&f1).unwrap(), short);
        assert_eq!(unpad_sphinx_frame(&f2).unwrap(), long);
    }
}
