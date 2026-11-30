use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const EDITION_COMMUNITY: &str = "Community Edition (AGPLv3)";
pub const EDITION_ENTERPRISE: &str = "Enterprise Edition";

pub const ALL_ENTERPRISE_FEATURES: &[&str] = &[
    "cli",
    "aibom",
    "org_policy",
    "byok_cloud",
    "pdf_sarif",
    "auto_patch",
];

/// Dev/test placeholder Ed25519 VerifyingKey (32 bytes, base64-encoded).
/// Production builds should compile with `AXOLABS_LICENSE_PUBKEY=<base64_32byte_pubkey>`.
/// Private signing keys are NEVER embedded in binaries or committed to git.
pub const DEV_PLACEHOLDER_PUBKEY_B64: &str = "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=";

#[derive(Debug, Error)]
pub enum LicenseError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid license format: {0}")]
    InvalidFormat(String),
    #[error("Invalid license signature")]
    InvalidSignature,
    #[error("License expired at UNIX timestamp {0}")]
    Expired(i64),
    #[error("Invalid verifying key configuration: {0}")]
    InvalidPublicKey(String),
    #[error("Enterprise license required for feature '{0}'. Activate via AI & Vault -> License & Edition or `axolabs-audit license activate`.")]
    FeatureLocked(String),
}

pub type LicenseResult<T> = Result<T, LicenseError>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LicensePayload {
    pub license_id: String,
    pub org_name: String,
    pub tier: String,
    pub seats: u32,
    pub issued_at: i64,
    pub expires_at: i64,
    pub features: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseStatus {
    pub edition: String,
    pub is_enterprise: bool,
    pub valid: bool,
    pub license_id: Option<String>,
    pub org_name: Option<String>,
    pub tier: Option<String>,
    pub seats: Option<u32>,
    pub issued_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub features: Vec<String>,
    pub license_path: String,
    pub error: Option<String>,
}

impl LicenseStatus {
    pub fn community(license_path: &Path, error: Option<String>) -> Self {
        Self {
            edition: EDITION_COMMUNITY.to_string(),
            is_enterprise: false,
            valid: false,
            license_id: None,
            org_name: None,
            tier: None,
            seats: None,
            issued_at: None,
            expires_at: None,
            features: Vec::new(),
            license_path: license_path.to_string_lossy().into_owned(),
            error,
        }
    }

    pub fn has_feature(&self, feature: &str) -> bool {
        self.is_enterprise
            && self.valid
            && (self.features.iter().any(|f| f == "*" || f == feature))
    }

    pub fn require_feature(&self, feature: &str) -> LicenseResult<()> {
        if self.has_feature(feature) {
            Ok(())
        } else {
            Err(LicenseError::FeatureLocked(feature.to_string()))
        }
    }
}

pub fn default_license_path() -> LicenseResult<PathBuf> {
    let home = dirs::home_dir()
        .ok_or_else(|| LicenseError::InvalidFormat("Cannot resolve user home directory".to_string()))?;
    Ok(home.join(".axolabs").join("license.key"))
}

/// Resolve the active Ed25519 verifying key (`AXOLABS_LICENSE_PUBKEY` compile-time env or dev placeholder).
pub fn active_verifying_key() -> LicenseResult<VerifyingKey> {
    let b64 = option_env!("AXOLABS_LICENSE_PUBKEY").unwrap_or(DEV_PLACEHOLDER_PUBKEY_B64);
    parse_verifying_key_b64(b64)
}

pub fn parse_verifying_key_b64(b64: &str) -> LicenseResult<VerifyingKey> {
    let bytes = B64_STD
        .decode(b64.trim())
        .map_err(|e| LicenseError::InvalidPublicKey(e.to_string()))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| LicenseError::InvalidPublicKey("Public key must be 32 bytes".to_string()))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| LicenseError::InvalidPublicKey(e.to_string()))
}

/// Pure-Rust offline Ed25519 license verification against an explicit verifying key and timestamp.
pub fn verify_license_with_key(
    license_str: &str,
    verifying_key: &VerifyingKey,
    now_ts: i64,
) -> LicenseResult<LicensePayload> {
    let trimmed = license_str.trim();
    let mut parts = trimmed.split('.');
    let prefix = parts
        .next()
        .ok_or_else(|| LicenseError::InvalidFormat("Missing AXO1 header".to_string()))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| LicenseError::InvalidFormat("Missing payload segment".to_string()))?;
    let sig_b64 = parts
        .next()
        .ok_or_else(|| LicenseError::InvalidFormat("Missing signature segment".to_string()))?;
    if parts.next().is_some() || prefix != "AXO1" {
        return Err(LicenseError::InvalidFormat(
            "Expected format AXO1.<base64url(payload)>.<base64url(signature)>".to_string(),
        ));
    }

    let sig_bytes = B64_URL
        .decode(sig_b64)
        .map_err(|_| LicenseError::InvalidFormat("Malformed base64url signature".to_string()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| LicenseError::InvalidFormat("Signature must be 64 bytes".to_string()))?;
    let signature = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify_strict(payload_b64.as_bytes(), &signature)
        .map_err(|_| LicenseError::InvalidSignature)?;

    let payload_bytes = B64_URL
        .decode(payload_b64)
        .map_err(|_| LicenseError::InvalidFormat("Malformed base64url payload".to_string()))?;
    let payload: LicensePayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| LicenseError::InvalidFormat(format!("Malformed payload JSON: {e}")))?;

    if payload.expires_at <= now_ts {
        return Err(LicenseError::Expired(payload.expires_at));
    }
    if payload.org_name.trim().is_empty() || payload.license_id.trim().is_empty() {
        return Err(LicenseError::InvalidFormat(
            "Payload must contain non-empty license_id and org_name".to_string(),
        ));
    }

    Ok(payload)
}

/// Sign a license payload with an Ed25519 `SigningKey` producing `AXO1.<payload>.<sig>`.
pub fn sign_license_payload(
    signing_key: &ed25519_dalek::SigningKey,
    payload: &LicensePayload,
) -> LicenseResult<String> {
    use ed25519_dalek::Signer;
    let json = serde_json::to_vec(payload)
        .map_err(|e| LicenseError::InvalidFormat(e.to_string()))?;
    let payload_b64 = B64_URL.encode(json);
    let sig = signing_key.sign(payload_b64.as_bytes());
    let sig_b64 = B64_URL.encode(sig.to_bytes());
    Ok(format!("AXO1.{payload_b64}.{sig_b64}"))
}

pub fn load_license_status_from_path(
    path: &Path,
    verifying_key: &VerifyingKey,
    now_ts: i64,
) -> LicenseStatus {
    if !path.is_file() {
        return LicenseStatus::community(path, None);
    }
    let Ok(raw) = std::fs::read_to_string(path) else {
        return LicenseStatus::community(path, Some("Unable to read license file".to_string()));
    };
    match verify_license_with_key(&raw, verifying_key, now_ts) {
        Ok(payload) => LicenseStatus {
            edition: EDITION_ENTERPRISE.to_string(),
            is_enterprise: payload.tier.eq_ignore_ascii_case("enterprise"),
            valid: true,
            license_id: Some(payload.license_id),
            org_name: Some(payload.org_name),
            tier: Some(payload.tier),
            seats: Some(payload.seats),
            issued_at: Some(payload.issued_at),
            expires_at: Some(payload.expires_at),
            features: payload.features,
            license_path: path.to_string_lossy().into_owned(),
            error: None,
        },
        Err(err) => LicenseStatus::community(path, Some(err.to_string())),
    }
}

pub fn activate_license_at_path(
    path: &Path,
    license_key: &str,
    verifying_key: &VerifyingKey,
    now_ts: i64,
) -> LicenseResult<LicenseStatus> {
    let trimmed = license_key.trim();
    verify_license_with_key(trimmed, verifying_key, now_ts)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, trimmed)?;
    Ok(load_license_status_from_path(path, verifying_key, now_ts))
}

pub fn get_current_license_status() -> LicenseStatus {
    let Ok(path) = default_license_path() else {
        return LicenseStatus::community(
            Path::new("~/.axolabs/license.key"),
            Some("Could not resolve home directory".to_string()),
        );
    };
    let Ok(vk) = active_verifying_key() else {
        return LicenseStatus::community(&path, Some("Invalid embedded verifying key".to_string()));
    };
    load_license_status_from_path(&path, &vk, chrono::Utc::now().timestamp())
}

pub fn activate_current_license(license_key: &str) -> LicenseResult<LicenseStatus> {
    let path = default_license_path()?;
    let vk = active_verifying_key()?;
    activate_license_at_path(&path, license_key, &vk, chrono::Utc::now().timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;
    use tempfile::TempDir;

    fn sample_payload(expires_at: i64) -> LicensePayload {
        LicensePayload {
            license_id: "lic-2026-0001".to_string(),
            org_name: "AxoLabs Enterprise".to_string(),
            tier: "enterprise".to_string(),
            seats: 25,
            issued_at: 1764480000,
            expires_at,
            features: ALL_ENTERPRISE_FEATURES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }

    #[test]
    fn test_ed25519_sign_verify_tamper_and_expiry() {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let now = 1770000000;
        let payload = sample_payload(now + 86400 * 365);

        let token = sign_license_payload(&signing_key, &payload).expect("sign");
        assert!(token.starts_with("AXO1."));

        // Valid verification
        assert!(active_verifying_key().is_ok());
        let verified = verify_license_with_key(&token, &verifying_key, now).expect("valid");
        assert_eq!(verified, payload);

        // Tampered payload must fail Ed25519 verification
        let parts: Vec<&str> = token.split('.').collect();
        let mut tampered_bytes = B64_URL.decode(parts[1]).expect("b64");
        tampered_bytes[10] ^= 0x01;
        let tampered_token = format!("AXO1.{}.{}", B64_URL.encode(tampered_bytes), parts[2]);
        assert!(matches!(
            verify_license_with_key(&tampered_token, &verifying_key, now),
            Err(LicenseError::InvalidSignature)
        ));

        // Wrong public key must fail
        let other_key = SigningKey::generate(&mut OsRng).verifying_key();
        assert!(matches!(
            verify_license_with_key(&token, &other_key, now),
            Err(LicenseError::InvalidSignature)
        ));

        // Expired license must fail
        let expired_payload = sample_payload(now - 10);
        let expired_token = sign_license_payload(&signing_key, &expired_payload).expect("sign exp");
        assert!(matches!(
            verify_license_with_key(&expired_token, &verifying_key, now),
            Err(LicenseError::Expired(_))
        ));
    }

    #[test]
    fn test_activation_and_feature_gates() {
        let dir = TempDir::new().expect("tempdir");
        let lic_path = dir.path().join(".axolabs/license.key");
        let signing_key = SigningKey::generate(&mut OsRng);
        let vk = signing_key.verifying_key();
        let now = 1770000000;

        // Before activation -> Community
        let before = load_license_status_from_path(&lic_path, &vk, now);
        assert!(!before.is_enterprise);
        assert_eq!(before.edition, EDITION_COMMUNITY);
        assert!(before.require_feature("cli").is_err());

        // Activate Enterprise license
        let payload = sample_payload(now + 100000);
        let key_str = sign_license_payload(&signing_key, &payload).expect("sign");
        let status = activate_license_at_path(&lic_path, &key_str, &vk, now).expect("activate");
        assert!(status.is_enterprise);
        assert!(status.valid);
        assert_eq!(status.org_name.as_deref(), Some("AxoLabs Enterprise"));
        assert!(status.require_feature("cli").is_ok());
        assert!(status.require_feature("aibom").is_ok());
        assert!(status.require_feature("org_policy").is_ok());
    }
}
