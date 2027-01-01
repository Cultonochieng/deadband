//! EIP-712 typed-data digest, deterministic ECDSA signing, and signer recovery for zero-gas stealth claims.
//!
//! Domain:
//!   name = "DeadbandStealthVault"
//!   version = "1"
//!   chainId = 97 (BNB Smart Chain Testnet) or configured chain ID
//!   verifyingContract = deployed DeadbandStealthVault address
//!
//! Primary Type:
//!   RelayClaim(address token,address stealthOwner,address destination,uint64 feeCapMicro,uint256 nonce,uint256 deadline,bytes32 ciphertextTag)

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::{keccak256, uncompressed_pubkey_to_evm_address};

pub const DOMAIN_NAME: &str = "DeadbandStealthVault";
pub const DOMAIN_VERSION: &str = "1";

const EIP712_DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
const RELAY_CLAIM_TYPE: &str =
    "RelayClaim(address token,address stealthOwner,address destination,uint64 feeCapMicro,uint256 nonce,uint256 deadline,bytes32 ciphertextTag)";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayClaimIntent {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub token: [u8; 20],
    pub stealth_owner: [u8; 20],
    pub destination: [u8; 20],
    pub fee_cap_micro: u64,
    pub nonce: u64,
    pub deadline: u64,
    pub ciphertext_tag: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRelayClaim {
    pub digest_hex: String,
    pub domain_separator_hex: String,
    pub struct_hash_hex: String,
    pub signature_hex: String,
    pub r_hex: String,
    pub s_hex: String,
    pub v: u8,
    pub signer_address: String,
}

fn pad_u64(val: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..32].copy_from_slice(&val.to_be_bytes());
    out
}

fn pad_address(addr: &[u8; 20]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..32].copy_from_slice(addr);
    out
}

pub fn domain_separator(chain_id: u64, verifying_contract: &[u8; 20]) -> [u8; 32] {
    let type_hash = keccak256(EIP712_DOMAIN_TYPE.as_bytes());
    let name_hash = keccak256(DOMAIN_NAME.as_bytes());
    let version_hash = keccak256(DOMAIN_VERSION.as_bytes());

    let mut enc = Vec::with_capacity(32 * 5);
    enc.extend_from_slice(&type_hash);
    enc.extend_from_slice(&name_hash);
    enc.extend_from_slice(&version_hash);
    enc.extend_from_slice(&pad_u64(chain_id));
    enc.extend_from_slice(&pad_address(verifying_contract));
    keccak256(&enc)
}

pub fn struct_hash(intent: &RelayClaimIntent) -> [u8; 32] {
    let type_hash = keccak256(RELAY_CLAIM_TYPE.as_bytes());
    let mut enc = Vec::with_capacity(32 * 8);
    enc.extend_from_slice(&type_hash);
    enc.extend_from_slice(&pad_address(&intent.token));
    enc.extend_from_slice(&pad_address(&intent.stealth_owner));
    enc.extend_from_slice(&pad_address(&intent.destination));
    enc.extend_from_slice(&pad_u64(intent.fee_cap_micro));
    enc.extend_from_slice(&pad_u64(intent.nonce));
    enc.extend_from_slice(&pad_u64(intent.deadline));
    enc.extend_from_slice(&intent.ciphertext_tag);
    keccak256(&enc)
}

pub fn eip712_digest(intent: &RelayClaimIntent) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let dom = domain_separator(intent.chain_id, &intent.verifying_contract);
    let sh = struct_hash(intent);
    let mut buf = [0u8; 66];
    buf[0] = 0x19;
    buf[1] = 0x01;
    buf[2..34].copy_from_slice(&dom);
    buf[34..66].copy_from_slice(&sh);
    (keccak256(&buf), dom, sh)
}

/// Sign a zero-gas RelayClaim using the stealth recipient's recovered secp256k1 private key.
pub fn sign_relay_claim(
    intent: &RelayClaimIntent,
    stealth_priv_key: &[u8; 32],
) -> Result<SignedRelayClaim, &'static str> {
    let signing_key =
        SigningKey::from_slice(stealth_priv_key).map_err(|_| "invalid stealth signing key")?;
    let signer_addr = uncompressed_pubkey_to_evm_address(
        signing_key.verifying_key().to_encoded_point(false).as_bytes(),
    )?;
    if signer_addr != intent.stealth_owner {
        return Err("signing key does not match intent.stealth_owner");
    }

    let (digest, dom, sh) = eip712_digest(intent);
    let (mut sig, mut recid) = signing_key
        .sign_prehash_recoverable(&digest)
        .map_err(|_| "ecdsa signing failed")?;

    // Enforce EIP-2 low-S canonical form explicitly
    if let Some(norm) = sig.normalize_s() {
        sig = norm;
        recid = RecoveryId::new(!recid.is_y_odd(), recid.is_x_reduced());
    }

    let sig_bytes = sig.to_bytes();
    let v = 27u8 + recid.to_byte();
    let mut full = [0u8; 65];
    full[..64].copy_from_slice(&sig_bytes);
    full[64] = v;

    Ok(SignedRelayClaim {
        digest_hex: format!("0x{}", hex::encode(digest)),
        domain_separator_hex: format!("0x{}", hex::encode(dom)),
        struct_hash_hex: format!("0x{}", hex::encode(sh)),
        signature_hex: format!("0x{}", hex::encode(full)),
        r_hex: format!("0x{}", hex::encode(&sig_bytes[..32])),
        s_hex: format!("0x{}", hex::encode(&sig_bytes[32..64])),
        v,
        signer_address: format!("0x{}", hex::encode(signer_addr)),
    })
}

/// Recover the EVM signer address from an EIP-712 RelayClaim intent and 65-byte (r, s, v) signature.
pub fn recover_relay_signer(
    intent: &RelayClaimIntent,
    signature_65: &[u8; 65],
) -> Result<[u8; 20], &'static str> {
    let sig = Signature::from_slice(&signature_65[..64]).map_err(|_| "invalid signature bytes")?;
    if sig.normalize_s().is_some() {
        return Err("non-canonical high-S signature rejected (EIP-2)");
    }
    let v_raw = signature_65[64];
    let recid_byte = match v_raw {
        27 | 28 => v_raw - 27,
        0 | 1 => v_raw,
        _ => return Err("invalid recovery v value"),
    };
    let recid = RecoveryId::from_byte(recid_byte).ok_or("invalid recovery id")?;
    let (digest, _, _) = eip712_digest(intent);
    let vk = VerifyingKey::recover_from_prehash(&digest, &sig, recid)
        .map_err(|_| "ecdsa recovery failed")?;
    uncompressed_pubkey_to_evm_address(vk.to_encoded_point(false).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stealth::{derive_stealth_payment, generate_key_bundle, scan_and_recover_stealth_key};

    fn hex_32(h: &str) -> [u8; 32] {
        let b = hex::decode(h.trim_start_matches("0x")).unwrap();
        let mut out = [0u8; 32];
        out.copy_from_slice(&b);
        out
    }

    fn hex_20(h: &str) -> [u8; 20] {
        let b = hex::decode(h.trim_start_matches("0x")).unwrap();
        let mut out = [0u8; 20];
        out.copy_from_slice(&b);
        out
    }

    fn hex_65(h: &str) -> [u8; 65] {
        let b = hex::decode(h.trim_start_matches("0x")).unwrap();
        let mut out = [0u8; 65];
        out.copy_from_slice(&b);
        out
    }

    #[test]
    fn stealth_recovered_key_signs_and_recovers_eip712_claim() {
        let s_priv = hex_32("5555555555555555555555555555555555555555555555555555555555555555");
        let v_priv = hex_32("6666666666666666666666666666666666666666666666666666666666666666");
        let eph = hex_32("7777777777777777777777777777777777777777777777777777777777777777");

        let bundle = generate_key_bundle(&s_priv, &v_priv).unwrap();
        let payment = derive_stealth_payment(&bundle.meta_address, &eph).unwrap();

        let spub: [u8; 33] = hex::decode(bundle.spending_pub_hex.trim_start_matches("0x"))
            .unwrap()
            .try_into()
            .unwrap();
        let eph_pub = hex::decode(payment.ephemeral_pub_hex.trim_start_matches("0x")).unwrap();
        let owner = hex_20(&payment.stealth_address);

        let scan = scan_and_recover_stealth_key(
            &v_priv,
            Some(&s_priv),
            &spub,
            &eph_pub,
            payment.view_tag,
            &owner,
        )
        .unwrap();
        let stealth_priv = hex_32(scan.stealth_priv_hex.as_ref().unwrap());

        let intent = RelayClaimIntent {
            chain_id: 97,
            verifying_contract: hex_20("0x1111111111111111111111111111111111111111"),
            token: hex_20("0xbD875FBC6048461f703691793049Da082CeF9e78"),
            stealth_owner: owner,
            destination: hex_20("0x9999999999999999999999999999999999999999"),
            fee_cap_micro: 250_000,
            nonce: 0,
            deadline: 1_800_000_000,
            ciphertext_tag: keccak256(b"cUSDC-handle-01"),
        };

        let signed = sign_relay_claim(&intent, &stealth_priv).unwrap();
        assert!(signed.v == 27 || signed.v == 28);
        let recovered = recover_relay_signer(&intent, &hex_65(&signed.signature_hex)).unwrap();
        assert_eq!(recovered, owner);
    }

    #[test]
    fn tampered_destination_or_nonce_or_chain_id_breaks_recovery() {
        let priv_key = hex_32("8888888888888888888888888888888888888888888888888888888888888888");
        let sk = SigningKey::from_slice(&priv_key).unwrap();
        let owner = uncompressed_pubkey_to_evm_address(
            sk.verifying_key().to_encoded_point(false).as_bytes(),
        )
        .unwrap();

        let intent = RelayClaimIntent {
            chain_id: 97,
            verifying_contract: hex_20("0x2222222222222222222222222222222222222222"),
            token: hex_20("0xbD875FBC6048461f703691793049Da082CeF9e78"),
            stealth_owner: owner,
            destination: hex_20("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            fee_cap_micro: 100_000,
            nonce: 3,
            deadline: 1_800_000_500,
            ciphertext_tag: keccak256(b"tag-3"),
        };
        let signed = sign_relay_claim(&intent, &priv_key).unwrap();
        let sig65 = hex_65(&signed.signature_hex);

        let mut bad_dest = intent.clone();
        bad_dest.destination = hex_20("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        assert_ne!(recover_relay_signer(&bad_dest, &sig65).unwrap(), owner);

        let mut bad_nonce = intent.clone();
        bad_nonce.nonce = 4;
        assert_ne!(recover_relay_signer(&bad_nonce, &sig65).unwrap(), owner);

        let mut bad_chain = intent.clone();
        bad_chain.chain_id = 56;
        assert_ne!(recover_relay_signer(&bad_chain, &sig65).unwrap(), owner);

        let mut bad_deadline = intent.clone();
        bad_deadline.deadline = intent.deadline + 1;
        assert_ne!(recover_relay_signer(&bad_deadline, &sig65).unwrap(), owner);
    }

    #[test]
    fn rejects_mismatched_signing_key_and_bad_v() {
        let priv_key = hex_32("9999999999999999999999999999999999999999999999999999999999999999");
        let intent = RelayClaimIntent {
            chain_id: 97,
            verifying_contract: hex_20("0x2222222222222222222222222222222222222222"),
            token: hex_20("0xbD875FBC6048461f703691793049Da082CeF9e78"),
            stealth_owner: hex_20("0x1234567890123456789012345678901234567890"),
            destination: hex_20("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            fee_cap_micro: 100_000,
            nonce: 0,
            deadline: 1_800_000_500,
            ciphertext_tag: [0x11; 32],
        };
        assert!(sign_relay_claim(&intent, &priv_key).is_err());

        let mut fake_sig = [1u8; 65];
        fake_sig[64] = 35;
        assert!(recover_relay_signer(&intent, &fake_sig).is_err());
    }

    #[test]
    fn tampered_fee_cap_and_ciphertext_tag_invalidate_signer() {
        let priv_key = hex_32("7171717171717171717171717171717171717171717171717171717171717171");
        let sk = SigningKey::from_slice(&priv_key).unwrap();
        let owner = uncompressed_pubkey_to_evm_address(
            sk.verifying_key().to_encoded_point(false).as_bytes(),
        )
        .unwrap();

        let intent = RelayClaimIntent {
            chain_id: 97,
            verifying_contract: hex_20("0x3333333333333333333333333333333333333333"),
            token: hex_20("0xbD875FBC6048461f703691793049Da082CeF9e78"),
            stealth_owner: owner,
            destination: hex_20("0xdddddddddddddddddddddddddddddddddddddddd"),
            fee_cap_micro: 50_000,
            nonce: 7,
            deadline: 1_900_000_000,
            ciphertext_tag: keccak256(b"handle-7"),
        };
        let signed = sign_relay_claim(&intent, &priv_key).unwrap();
        let sig65 = hex_65(&signed.signature_hex);

        let mut bad_fee = intent.clone();
        bad_fee.fee_cap_micro = 500_000;
        assert_ne!(recover_relay_signer(&bad_fee, &sig65).unwrap(), owner);

        let mut bad_tag = intent.clone();
        bad_tag.ciphertext_tag = keccak256(b"handle-8");
        assert_ne!(recover_relay_signer(&bad_tag, &sig65).unwrap(), owner);

        let mut bad_contract = intent.clone();
        bad_contract.verifying_contract = hex_20("0x4444444444444444444444444444444444444444");
        assert_ne!(recover_relay_signer(&bad_contract, &sig65).unwrap(), owner);
    }

    #[test]
    fn high_s_malleated_signature_rejected_by_eip2_check() {
        let priv_key = hex_32("4242424242424242424242424242424242424242424242424242424242424242");
        let sk = SigningKey::from_slice(&priv_key).unwrap();
        let owner = uncompressed_pubkey_to_evm_address(
            sk.verifying_key().to_encoded_point(false).as_bytes(),
        )
        .unwrap();

        let intent = RelayClaimIntent {
            chain_id: 97,
            verifying_contract: hex_20("0x5555555555555555555555555555555555555555"),
            token: hex_20("0xbD875FBC6048461f703691793049Da082CeF9e78"),
            stealth_owner: owner,
            destination: hex_20("0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
            fee_cap_micro: 10_000,
            nonce: 0,
            deadline: 1_900_000_000,
            ciphertext_tag: [0x22; 32],
        };
        let signed = sign_relay_claim(&intent, &priv_key).unwrap();
        let mut sig65 = hex_65(&signed.signature_hex);
        // Flip s -> n - s using k256 Scalar negation to forge a high-S malleated copy
        let s_scalar = <k256::Scalar as k256::elliptic_curve::ops::Reduce<k256::U256>>::reduce_bytes(
            (&sig65[32..64]).into(),
        );
        let high_s = -s_scalar;
        sig65[32..64].copy_from_slice(&high_s.to_bytes());
        sig65[64] = if sig65[64] == 27 { 28 } else { 27 };
        assert!(recover_relay_signer(&intent, &sig65).is_err());
    }

    #[test]
    fn domain_separator_changes_across_chains_and_contracts() {
        let c1 = hex_20("0x1111111111111111111111111111111111111111");
        let c2 = hex_20("0x2222222222222222222222222222222222222222");
        assert_ne!(domain_separator(97, &c1), domain_separator(56, &c1));
        assert_ne!(domain_separator(97, &c1), domain_separator(97, &c2));
    }
}
