use crate::error::{AppError, AppResult};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionContext {
    pub username: String,
    pub hostname: String,
    pub home_dir: String,
    pub extra_secrets: Vec<String>,
}

/// Ephemeral in-memory Token Vault storing only reversible non-secret tokens.
#[derive(Debug, Default)]
pub struct TokenVault {
    token_to_original: HashMap<String, String>,
    lan_ip_counter: usize,
    mac_counter: usize,
}

impl TokenVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_reversible(&mut self, token: String, original: String) {
        self.token_to_original.insert(token, original);
    }

    pub fn next_lan_ip_token(&mut self, ip: &str) -> String {
        if let Some((tok, _)) = self
            .token_to_original
            .iter()
            .find(|(_, orig)| orig.as_str() == ip)
        {
            return tok.clone();
        }
        self.lan_ip_counter += 1;
        let tok = format!("[LAN_IP_{}]", self.lan_ip_counter);
        self.token_to_original.insert(tok.clone(), ip.to_string());
        tok
    }

    pub fn next_mac_token(&mut self, mac: &str) -> String {
        if let Some((tok, _)) = self
            .token_to_original
            .iter()
            .find(|(_, orig)| orig.as_str() == mac)
        {
            return tok.clone();
        }
        self.mac_counter += 1;
        let tok = format!("[MAC_{}]", self.mac_counter);
        self.token_to_original.insert(tok.clone(), mac.to_string());
        tok
    }

    /// Re-hydrate reversible placeholders for local user display.
    pub fn rehydrate(&self, text: &str) -> String {
        let mut out = text.to_string();
        for (token, original) in &self.token_to_original {
            out = out.replace(token, original);
        }
        out
    }

    /// Securely clear all reversible mappings from memory after display hydration.
    pub fn wipe(&mut self) {
        for v in self.token_to_original.values_mut() {
            v.clear();
        }
        self.token_to_original.clear();
        self.lan_ip_counter = 0;
        self.mac_counter = 0;
    }

    pub fn len(&self) -> usize {
        self.token_to_original.len()
    }

    pub fn is_empty(&self) -> bool {
        self.token_to_original.is_empty()
    }
}

/// 4-Stage PII & Secret Redaction Pipeline.
pub struct FourStageRedactor;

impl FourStageRedactor {
    /// Apply Stages 1–4 to `input` and populate `vault` with reversible mappings.
    pub fn redact(input: &str, ctx: &RedactionContext, vault: &mut TokenVault) -> String {
        let mut text = input.to_string();

        // Stage 1 (Irreversible): Destroy all secrets & API keys
        for raw_secret in &ctx.extra_secrets {
            if raw_secret.len() >= 6 {
                text = text.replace(raw_secret, "[REDACTED_SECRET]");
            }
        }
        let secret_patterns = [
            r"sk-(?:proj-)?[a-zA-Z0-9]{20,}",
            r"sk-ant-api03-[a-zA-Z0-9\-_]{30,}",
            r"AIzaSy[a-zA-Z0-9\-_]{25,}",
            r"gsk_[a-zA-Z0-9]{32,}",
            r"apify_api_[a-zA-Z0-9]{24,}",
            r"AKIA[0-9A-Z]{16}",
            r"ghp_[a-zA-Z0-9]{30,}",
            r"(?i)bearer\s+[a-zA-Z0-9\-_\.=]{16,}",
        ];
        for pat in secret_patterns {
            if let Ok(re) = Regex::new(pat) {
                text = re.replace_all(&text, "[REDACTED_SECRET]").into_owned();
            }
        }

        // Stage 2 (Reversible): Replace home_dir (both slash styles), hostname, and username
        if !ctx.home_dir.trim().is_empty() {
            let home = ctx.home_dir.trim();
            let home_fwd = home.replace('\\', "/");
            let home_bwd = home.replace('/', "\\");
            let home_json_escaped = home_bwd.replace('\\', "\\\\");
            if text.contains(&home_json_escaped) {
                text = text.replace(&home_json_escaped, "[HOME_DIR]");
            }
            if text.contains(&home_bwd) {
                text = text.replace(&home_bwd, "[HOME_DIR]");
            }
            if text.contains(&home_fwd) {
                text = text.replace(&home_fwd, "[HOME_DIR]");
            }
            vault.insert_reversible("[HOME_DIR]".to_string(), home.to_string());
        }

        if !ctx.hostname.trim().is_empty() && ctx.hostname != "localhost" {
            let host = ctx.hostname.trim();
            if text.contains(host) {
                text = text.replace(host, "[HOST_1]");
            }
            vault.insert_reversible("[HOST_1]".to_string(), host.to_string());
        }

        if !ctx.username.trim().is_empty() && ctx.username != "unknown" {
            let user = ctx.username.trim();
            if text.contains(user) {
                text = text.replace(user, "[USER_1]");
            }
            vault.insert_reversible("[USER_1]".to_string(), user.to_string());
        }

        // Stage 3 (Reversible): Map RFC1918 LAN IPs & MAC addresses, preserving 127.0.0.1 and 0.0.0.0
        if let Ok(ip_re) = Regex::new(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b",
        ) {
            let mut ips: Vec<String> = ip_re
                .find_iter(&text)
                .map(|m| m.as_str().to_string())
                .collect();
            ips.sort();
            ips.dedup();
            for ip in ips {
                if ip == "127.0.0.1" || ip == "0.0.0.0" {
                    continue;
                }
                let tok = vault.next_lan_ip_token(&ip);
                text = text.replace(&ip, &tok);
            }
        }

        if let Ok(mac_re) = Regex::new(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b") {
            let mut macs: Vec<String> = mac_re
                .find_iter(&text)
                .map(|m| m.as_str().to_string())
                .collect();
            macs.sort();
            macs.dedup();
            for mac in macs {
                let tok = vault.next_mac_token(&mac);
                text = text.replace(&mac, &tok);
            }
        }

        // Stage 4 (Irreversible): Mask email addresses
        if let Ok(email_re) = Regex::new(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b") {
            text = email_re
                .replace_all(&text, "[REDACTED_EMAIL]")
                .into_owned();
        }

        text
    }

    /// Zero-Leak Assertion gate: fails with `RedactionViolation` if any sensitive token survived.
    pub fn assert_zero_leak(serialized_payload: &str, ctx: &RedactionContext) -> AppResult<()> {
        if !ctx.username.trim().is_empty()
            && ctx.username != "unknown"
            && ctx.username.len() >= 3
            && serialized_payload.contains(ctx.username.trim())
        {
            return Err(AppError::RedactionViolation(
                "Zero-leak gate caught unredacted OS username in outbound payload".to_string(),
            ));
        }
        if !ctx.hostname.trim().is_empty()
            && ctx.hostname != "localhost"
            && ctx.hostname.len() >= 3
            && serialized_payload.contains(ctx.hostname.trim())
        {
            return Err(AppError::RedactionViolation(
                "Zero-leak gate caught unredacted hostname in outbound payload".to_string(),
            ));
        }
        if !ctx.home_dir.trim().is_empty() && serialized_payload.contains(ctx.home_dir.trim()) {
            return Err(AppError::RedactionViolation(
                "Zero-leak gate caught unredacted home directory in outbound payload".to_string(),
            ));
        }
        for sec in &ctx.extra_secrets {
            if sec.len() >= 6 && serialized_payload.contains(sec) {
                return Err(AppError::RedactionViolation(
                    "Zero-leak gate caught unredacted secret in outbound payload".to_string(),
                ));
            }
        }
        for pat in [
            r"sk-(?:proj-)?[a-zA-Z0-9]{20,}",
            r"sk-ant-api03-[a-zA-Z0-9\-_]{30,}",
            r"AIzaSy[a-zA-Z0-9\-_]{25,}",
            r"AKIA[0-9A-Z]{16}",
        ] {
            if let Ok(re) = Regex::new(pat) {
                if re.is_match(serialized_payload) {
                    return Err(AppError::RedactionViolation(
                        "Zero-leak gate caught API key pattern in outbound payload".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_four_stage_redaction_preserves_loopback_and_passes_zero_leak() {
        let secret = "sk-proj-Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4";
        let ctx = RedactionContext {
            username: "alice_sec".to_string(),
            hostname: "workstation-99".to_string(),
            home_dir: "C:\\Users\\alice_sec".to_string(),
            extra_secrets: vec![secret.to_string()],
        };
        let raw = format!(
            "User alice_sec on workstation-99 ran C:\\Users\\alice_sec\\app with key {secret}, LAN 192.168.1.45, MAC AA:BB:CC:DD:EE:FF, email alice@corp.example, bound 0.0.0.0 and 127.0.0.1"
        );

        let mut vault = TokenVault::new();
        let redacted = FourStageRedactor::redact(&raw, &ctx, &mut vault);

        assert!(!redacted.contains("alice_sec"));
        assert!(!redacted.contains("workstation-99"));
        assert!(!redacted.contains(secret));
        assert!(!redacted.contains("192.168.1.45"));
        assert!(!redacted.contains("AA:BB:CC:DD:EE:FF"));
        assert!(!redacted.contains("alice@corp.example"));

        assert!(redacted.contains("[REDACTED_SECRET]"));
        assert!(redacted.contains("[USER_1]"));
        assert!(redacted.contains("[HOST_1]"));
        assert!(redacted.contains("[HOME_DIR]"));
        assert!(redacted.contains("[LAN_IP_1]"));
        assert!(redacted.contains("[MAC_1]"));
        assert!(redacted.contains("[REDACTED_EMAIL]"));
        // Must preserve 0.0.0.0 and 127.0.0.1!
        assert!(redacted.contains("0.0.0.0"));
        assert!(redacted.contains("127.0.0.1"));

        FourStageRedactor::assert_zero_leak(&redacted, &ctx).expect("zero leak pass");

        let restored = vault.rehydrate("Check [HOME_DIR] on [HOST_1] ([LAN_IP_1])");
        assert!(restored.contains("C:\\Users\\alice_sec"));
        assert!(restored.contains("workstation-99"));
        assert!(restored.contains("192.168.1.45"));

        vault.wipe();
        assert!(vault.is_empty());
    }

    #[test]
    fn test_zero_leak_assertion_blocks_unredacted_payload() {
        let ctx = RedactionContext {
            username: "alice_sec".to_string(),
            hostname: "prod-laptop".to_string(),
            home_dir: "/home/alice_sec".to_string(),
            extra_secrets: vec!["AKIAIOSFODNN7EXAMPLE".to_string()],
        };
        let leaked = "Payload containing alice_sec";
        let err = FourStageRedactor::assert_zero_leak(leaked, &ctx)
            .expect_err("must reject unredacted username");
        assert_eq!(err.code(), "REDACTION_VIOLATION");

        let leaked_key = "Payload containing AKIAIOSFODNN7EXAMPLE";
        assert!(FourStageRedactor::assert_zero_leak(leaked_key, &ctx).is_err());
    }
}
