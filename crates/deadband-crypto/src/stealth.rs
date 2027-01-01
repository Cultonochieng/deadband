//! EIP-5564 dual-key secp256k1 stealth address derivation and 1-byte view-tag scanning.
//!
//! Scheme ID 1 (SECP256k1 with view tags):
//! - Meta-address encodes compressed spending public key S (33 bytes) || compressed viewing public key V (33 bytes).
//! - Sender picks ephemeral secret r, computes R = r*G, shared secret S_ecdh = r*V,
//!   h = keccak256(compressed(S_ecdh)), view_tag = h[0], and P_stealth = S + h*G.
//! - Recipient checks h'[0] == view_tag using only v_priv and R (rejecting 255/256 non-matching
//!   announcements in O(1) without touching the spending key), then recovers p_stealth = (s_priv + h') mod n.

use alloc::format;
use alloc::string::String;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{ProjectivePoint, PublicKey, Scalar, SecretKey, U256};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{keccak256, uncompressed_pubkey_to_evm_address};

pub const EIP5564_SCHEME_ID: u64 = 1;
pub const META_PREFIX: &str = "st:bnb:0x";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthKeyBundle {
    pub spending_priv_hex: String,
    pub viewing_priv_hex: String,
    pub spending_pub_hex: String,
    pub viewing_pub_hex: String,
    pub meta_address: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthPayment {
    pub scheme_id: u64,
    pub stealth_address: String,
    pub ephemeral_pub_hex: String,
    pub view_tag: u8,
    pub shared_secret_hash_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthScanMatch {
    pub matched: bool,
    pub view_tag_passed: bool,
    pub stealth_address: Option<String>,
    pub stealth_priv_hex: Option<String>,
}

fn secret_to_compressed_pub(secret: &[u8; 32]) -> Result<[u8; 33], &'static str> {
    let sk = SecretKey::from_slice(secret).map_err(|_| "invalid secp256k1 secret key")?;
    let pk = sk.public_key();
    let enc = pk.to_encoded_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(enc.as_bytes());
    Ok(out)
}

fn scalar_from_hash(digest: &[u8; 32]) -> Result<Scalar, &'static str> {
    let scalar = <Scalar as Reduce<U256>>::reduce_bytes(digest.into());
    if bool::from(scalar.is_zero()) {
        return Err("degenerate zero stealth scalar");
    }
    Ok(scalar)
}

/// Generate a dual-key EIP-5564 stealth meta-address from 64 bytes of caller-supplied entropy.
pub fn generate_key_bundle(
    spending_secret: &[u8; 32],
    viewing_secret: &[u8; 32],
) -> Result<StealthKeyBundle, &'static str> {
    let s_pub = secret_to_compressed_pub(spending_secret)?;
    let v_pub = secret_to_compressed_pub(viewing_secret)?;

    let mut meta_raw = [0u8; 66];
    meta_raw[..33].copy_from_slice(&s_pub);
    meta_raw[33..].copy_from_slice(&v_pub);

    Ok(StealthKeyBundle {
        spending_priv_hex: format!("0x{}", hex::encode(spending_secret)),
        viewing_priv_hex: format!("0x{}", hex::encode(viewing_secret)),
        spending_pub_hex: format!("0x{}", hex::encode(s_pub)),
        viewing_pub_hex: format!("0x{}", hex::encode(v_pub)),
        meta_address: format!("{META_PREFIX}{}", hex::encode(meta_raw)),
    })
}

/// Parse `st:bnb:0x<66-byte hex>` (or raw `0x<66-byte hex>`) into compressed spending & viewing pubkeys.
pub fn parse_meta_address(meta_address: &str) -> Result<(PublicKey, PublicKey), &'static str> {
    let trimmed = meta_address.trim();
    let hex_body = if let Some(rest) = trimmed.strip_prefix(META_PREFIX) {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("st:eth:0x") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("0x") {
        rest
    } else {
        return Err("meta-address must start with st:bnb:0x or 0x");
    };

    let bytes = hex::decode(hex_body).map_err(|_| "invalid hex in stealth meta-address")?;
    if bytes.len() != 66 {
        return Err("stealth meta-address must decode to exactly 66 bytes");
    }

    let spending_pk =
        PublicKey::from_sec1_bytes(&bytes[..33]).map_err(|_| "invalid spending public key")?;
    let viewing_pk =
        PublicKey::from_sec1_bytes(&bytes[33..66]).map_err(|_| "invalid viewing public key")?;
    Ok((spending_pk, viewing_pk))
}

/// Derive a one-time EIP-5564 stealth address, ephemeral public key, and 1-byte view tag.
pub fn derive_stealth_payment(
    meta_address: &str,
    ephemeral_secret: &[u8; 32],
) -> Result<StealthPayment, &'static str> {
    let (spending_pk, viewing_pk) = parse_meta_address(meta_address)?;

    let eph_sk = SecretKey::from_slice(ephemeral_secret).map_err(|_| "invalid ephemeral secret")?;
    let eph_scalar = *eph_sk.to_nonzero_scalar();
    let eph_pub_enc = eph_sk.public_key().to_encoded_point(true);

    // ECDH shared point S = r * V_pub
    let shared_point = (viewing_pk.to_projective() * eph_scalar).to_affine();
    let shared_pk = PublicKey::from_affine(shared_point).map_err(|_| "degenerate shared secret")?;
    let shared_compressed = shared_pk.to_encoded_point(true);
    let shared_hash = keccak256(shared_compressed.as_bytes());
    let view_tag = shared_hash[0];

    let tweak = scalar_from_hash(&shared_hash)?;
    let stealth_point = (spending_pk.to_projective() + (ProjectivePoint::GENERATOR * tweak)).to_affine();
    let stealth_pk =
        PublicKey::from_affine(stealth_point).map_err(|_| "degenerate stealth public key")?;
    let stealth_addr = uncompressed_pubkey_to_evm_address(stealth_pk.to_encoded_point(false).as_bytes())?;

    Ok(StealthPayment {
        scheme_id: EIP5564_SCHEME_ID,
        stealth_address: format!("0x{}", hex::encode(stealth_addr)),
        ephemeral_pub_hex: format!("0x{}", hex::encode(eph_pub_enc.as_bytes())),
        view_tag,
        shared_secret_hash_hex: format!("0x{}", hex::encode(shared_hash)),
    })
}

/// Scan an EIP-5564 announcement using the recipient's viewing key (and optional spending key to recover signing authority).
pub fn scan_and_recover_stealth_key(
    viewing_secret: &[u8; 32],
    spending_secret: Option<&[u8; 32]>,
    spending_pub_compressed: &[u8; 33],
    ephemeral_pub_bytes: &[u8],
    announced_view_tag: u8,
    announced_stealth_addr: &[u8; 20],
) -> Result<StealthScanMatch, &'static str> {
    let view_sk = SecretKey::from_slice(viewing_secret).map_err(|_| "invalid viewing secret")?;
    let view_scalar = *view_sk.to_nonzero_scalar();
    let eph_pk =
        PublicKey::from_sec1_bytes(ephemeral_pub_bytes).map_err(|_| "invalid ephemeral pubkey")?;

    let shared_point = (eph_pk.to_projective() * view_scalar).to_affine();
    let shared_pk = PublicKey::from_affine(shared_point).map_err(|_| "degenerate shared secret")?;
    let shared_hash = keccak256(shared_pk.to_encoded_point(true).as_bytes());

    // O(1) 1-byte view-tag short circuit (filters 255/256 unrelated announcements before EC add)
    if shared_hash[0] != announced_view_tag {
        return Ok(StealthScanMatch {
            matched: false,
            view_tag_passed: false,
            stealth_address: None,
            stealth_priv_hex: None,
        });
    }

    let tweak = scalar_from_hash(&shared_hash)?;
    let spending_pk =
        PublicKey::from_sec1_bytes(spending_pub_compressed).map_err(|_| "invalid spending pubkey")?;
    let stealth_point = (spending_pk.to_projective() + (ProjectivePoint::GENERATOR * tweak)).to_affine();
    let stealth_pk =
        PublicKey::from_affine(stealth_point).map_err(|_| "degenerate stealth public key")?;
    let derived_addr =
        uncompressed_pubkey_to_evm_address(stealth_pk.to_encoded_point(false).as_bytes())?;

    if &derived_addr != announced_stealth_addr {
        return Ok(StealthScanMatch {
            matched: false,
            view_tag_passed: true,
            stealth_address: None,
            stealth_priv_hex: None,
        });
    }

    let recovered_priv = if let Some(s_bytes) = spending_secret {
        let spend_sk = SecretKey::from_slice(s_bytes).map_err(|_| "invalid spending secret")?;
        let spend_scalar = *spend_sk.to_nonzero_scalar();
        let stealth_scalar = spend_scalar + tweak;
        if bool::from(stealth_scalar.is_zero()) {
            return Err("degenerate zero stealth private key");
        }
        let raw = Zeroizing::new(stealth_scalar.to_bytes());
        let recovered_sk =
            SecretKey::from_slice(&raw[..]).map_err(|_| "failed to construct recovered key")?;
        let check_addr = uncompressed_pubkey_to_evm_address(
            recovered_sk.public_key().to_encoded_point(false).as_bytes(),
        )?;
        if &check_addr != announced_stealth_addr {
            return Err("recovered private key does not match stealth address");
        }
        Some(format!("0x{}", hex::encode(&raw[..])))
    } else {
        None
    };

    Ok(StealthScanMatch {
        matched: true,
        view_tag_passed: true,
        stealth_address: Some(format!("0x{}", hex::encode(derived_addr))),
        stealth_priv_hex: recovered_priv,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_32(h: &str) -> [u8; 32] {
        let v = hex::decode(h.trim_start_matches("0x")).unwrap();
        let mut a = [0u8; 32];
        a.copy_from_slice(&v);
        a
    }

    fn hex_to_20(h: &str) -> [u8; 20] {
        let v = hex::decode(h.trim_start_matches("0x")).unwrap();
        let mut a = [0u8; 20];
        a.copy_from_slice(&v);
        a
    }

    fn hex_to_33(h: &str) -> [u8; 33] {
        let v = hex::decode(h.trim_start_matches("0x")).unwrap();
        let mut a = [0u8; 33];
        a.copy_from_slice(&v);
        a
    }

    #[test]
    fn stealth_roundtrip_and_private_key_recovery() {
        let s_priv = hex_to_32("1111111111111111111111111111111111111111111111111111111111111111");
        let v_priv = hex_to_32("2222222222222222222222222222222222222222222222222222222222222222");
        let eph = hex_to_32("3333333333333333333333333333333333333333333333333333333333333333");

        let bundle = generate_key_bundle(&s_priv, &v_priv).unwrap();
        assert!(bundle.meta_address.starts_with(META_PREFIX));

        let payment = derive_stealth_payment(&bundle.meta_address, &eph).unwrap();
        assert_eq!(payment.scheme_id, 1);

        let eph_pub = hex::decode(payment.ephemeral_pub_hex.trim_start_matches("0x")).unwrap();
        let scan = scan_and_recover_stealth_key(
            &v_priv,
            Some(&s_priv),
            &hex_to_33(&bundle.spending_pub_hex),
            &eph_pub,
            payment.view_tag,
            &hex_to_20(&payment.stealth_address),
        )
        .unwrap();

        assert!(scan.matched);
        assert!(scan.view_tag_passed);
        assert_eq!(scan.stealth_address.as_deref(), Some(payment.stealth_address.as_str()));
        assert!(scan.stealth_priv_hex.is_some());
    }

    #[test]
    fn view_tag_short_circuits_non_matching_announcement() {
        let s_priv = hex_to_32("1010101010101010101010101010101010101010101010101010101010101010");
        let v_priv = hex_to_32("2020202020202020202020202020202020202020202020202020202020202020");
        let eph = hex_to_32("3030303030303030303030303030303030303030303030303030303030303030");

        let bundle = generate_key_bundle(&s_priv, &v_priv).unwrap();
        let payment = derive_stealth_payment(&bundle.meta_address, &eph).unwrap();
        let eph_pub = hex::decode(payment.ephemeral_pub_hex.trim_start_matches("0x")).unwrap();

        let wrong_tag = payment.view_tag.wrapping_add(1);
        let scan = scan_and_recover_stealth_key(
            &v_priv,
            Some(&s_priv),
            &hex_to_33(&bundle.spending_pub_hex),
            &eph_pub,
            wrong_tag,
            &hex_to_20(&payment.stealth_address),
        )
        .unwrap();

        assert!(!scan.matched);
        assert!(!scan.view_tag_passed);
        assert!(scan.stealth_priv_hex.is_none());
    }

    #[test]
    fn wrong_viewing_key_cannot_recover_stealth_payment() {
        let s_priv = hex_to_32("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let v_priv = hex_to_32("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        let other_v = hex_to_32("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc");
        let eph = hex_to_32("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd");

        let bundle = generate_key_bundle(&s_priv, &v_priv).unwrap();
        let payment = derive_stealth_payment(&bundle.meta_address, &eph).unwrap();
        let eph_pub = hex::decode(payment.ephemeral_pub_hex.trim_start_matches("0x")).unwrap();

        let scan = scan_and_recover_stealth_key(
            &other_v,
            Some(&s_priv),
            &hex_to_33(&bundle.spending_pub_hex),
            &eph_pub,
            payment.view_tag,
            &hex_to_20(&payment.stealth_address),
        )
        .unwrap();

        assert!(!scan.matched);
        assert!(scan.stealth_priv_hex.is_none());
    }

    #[test]
    fn distinct_ephemerals_produce_unlinkable_addresses() {
        let s_priv = hex_to_32("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
        let v_priv = hex_to_32("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40");
        let e1 = hex_to_32("4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60");
        let e2 = hex_to_32("6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80");

        let bundle = generate_key_bundle(&s_priv, &v_priv).unwrap();
        let p1 = derive_stealth_payment(&bundle.meta_address, &e1).unwrap();
        let p2 = derive_stealth_payment(&bundle.meta_address, &e2).unwrap();
        assert_ne!(p1.stealth_address, p2.stealth_address);
        assert_ne!(p1.ephemeral_pub_hex, p2.ephemeral_pub_hex);
    }

    #[test]
    fn view_only_scan_matches_without_exposing_spending_key() {
        let s_priv = hex_to_32("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
        let v_priv = hex_to_32("fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321");
        let eph = hex_to_32("0f0e0d0c0b0a090807060504030201000f0e0d0c0b0a09080706050403020100");

        let bundle = generate_key_bundle(&s_priv, &v_priv).unwrap();
        let payment = derive_stealth_payment(&bundle.meta_address, &eph).unwrap();
        let eph_pub = hex::decode(payment.ephemeral_pub_hex.trim_start_matches("0x")).unwrap();

        let scan = scan_and_recover_stealth_key(
            &v_priv,
            None,
            &hex_to_33(&bundle.spending_pub_hex),
            &eph_pub,
            payment.view_tag,
            &hex_to_20(&payment.stealth_address),
        )
        .unwrap();

        assert!(scan.matched);
        assert!(scan.stealth_priv_hex.is_none());
    }

    #[test]
    fn rejects_malformed_meta_address_and_zero_secret() {
        assert!(parse_meta_address("st:bnb:0xdeadbeef").is_err());
        assert!(parse_meta_address("invalid_prefix").is_err());
        let zero = [0u8; 32];
        let valid = [1u8; 32];
        assert!(generate_key_bundle(&zero, &valid).is_err());
        assert!(generate_key_bundle(&valid, &zero).is_err());
    }

    #[test]
    fn rejects_tampered_announced_address_even_with_matching_view_tag() {
        let s_priv = hex_to_32("1111111111111111111111111111111111111111111111111111111111111111");
        let v_priv = hex_to_32("2222222222222222222222222222222222222222222222222222222222222222");
        let eph = hex_to_32("3333333333333333333333333333333333333333333333333333333333333333");

        let bundle = generate_key_bundle(&s_priv, &v_priv).unwrap();
        let payment = derive_stealth_payment(&bundle.meta_address, &eph).unwrap();
        let eph_pub = hex::decode(payment.ephemeral_pub_hex.trim_start_matches("0x")).unwrap();
        let mut fake_addr = hex_to_20(&payment.stealth_address);
        fake_addr[19] ^= 0xff;

        let scan = scan_and_recover_stealth_key(
            &v_priv,
            Some(&s_priv),
            &hex_to_33(&bundle.spending_pub_hex),
            &eph_pub,
            payment.view_tag,
            &fake_addr,
        )
        .unwrap();

        assert!(scan.view_tag_passed);
        assert!(!scan.matched);
        assert!(scan.stealth_priv_hex.is_none());
    }
}
