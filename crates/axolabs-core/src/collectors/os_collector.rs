use crate::collectors::{compute_asset_id, NormalizedAsset};
use crate::error::AppResult;
use serde::{Deserialize, Serialize};
use std::process::Command;
use sysinfo::{System, Users};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum EncryptionStatus {
    Enabled,
    Disabled,
    RequiresElevation,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum FirewallStatus {
    Enabled,
    PartiallyDisabled,
    Disabled,
    RequiresElevation,
    Unknown,
}

/// Optional read-only JSON payload produced by an out-of-process elevated helper.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevatedOsTelemetry {
    pub disk_encryption: EncryptionStatus,
    pub encryption_detail: String,
    pub firewall_status: FirewallStatus,
    pub firewall_detail: String,
    pub sudoers_nopasswd_entries: Vec<String>,
}

/// Interface for an isolated, read-only elevated helper (mocked in unprivileged tests).
pub trait ElevatedTelemetryProvider: Send + Sync {
    fn collect_elevated(&self) -> AppResult<ElevatedOsTelemetry>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsTelemetry {
    pub host_os: String,
    pub os_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub hostname: String,
    pub current_user: String,
    pub home_dir: String,
    pub local_users: Vec<String>,
    pub admin_users: Vec<String>,
    pub disk_encryption: EncryptionStatus,
    pub disk_encryption_detail: String,
    pub firewall_status: FirewallStatus,
    pub firewall_detail: String,
    pub sudoers_nopasswd_entries: Vec<String>,
}

/// Collect unprivileged OS telemetry without ever invoking `sudo` or UAC prompts.
pub fn collect_os_telemetry(
    elevated_provider: Option<&dyn ElevatedTelemetryProvider>,
) -> AppResult<OsTelemetry> {
    let host_os = std::env::consts::OS.to_string();
    let os_name = System::name().unwrap_or_else(|_| host_os.clone());
    let os_version = System::os_version().unwrap_or_else(|_| "unknown".to_string());
    let kernel_version = System::kernel_version().unwrap_or_else(|_| "unknown".to_string());
    let hostname = System::host_name().unwrap_or_else(|_| "localhost".to_string());
    let current_user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown".to_string());
    let home_dir = dirs::home_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let mut local_users = Vec::new();
    let mut admin_users = Vec::new();
    if let Ok(users) = Users::new_with_refreshed_list() {
        for user in &users {
            let name = user.name().to_string();
            let is_admin = user.groups().iter().any(|g| {
                let gn = g.name().to_ascii_lowercase();
                gn.contains("admin") || gn == "sudo" || gn == "wheel" || gn == "root"
            });
            if is_admin {
                admin_users.push(name.clone());
            }
            local_users.push(name);
        }
    }

    let (mut disk_encryption, mut disk_encryption_detail) = probe_disk_encryption_unprivileged();
    let (mut firewall_status, mut firewall_detail) = probe_firewall_unprivileged();
    let mut sudoers_nopasswd_entries = Vec::new();

    if let Some(provider) = elevated_provider {
        if let Ok(elevated) = provider.collect_elevated() {
            disk_encryption = elevated.disk_encryption;
            disk_encryption_detail = elevated.encryption_detail;
            firewall_status = elevated.firewall_status;
            firewall_detail = elevated.firewall_detail;
            sudoers_nopasswd_entries = elevated.sudoers_nopasswd_entries;
        }
    }

    Ok(OsTelemetry {
        host_os,
        os_name,
        os_version,
        kernel_version,
        hostname,
        current_user,
        home_dir,
        local_users,
        admin_users,
        disk_encryption,
        disk_encryption_detail,
        firewall_status,
        firewall_detail,
        sudoers_nopasswd_entries,
    })
}

pub fn os_telemetry_to_assets(scan_id: &str, os: &OsTelemetry) -> Vec<NormalizedAsset> {
    let location = os.hostname.clone();
    let asset_id = compute_asset_id(scan_id, "OS", &os.os_name, &location);
    vec![NormalizedAsset {
        asset_id,
        scan_id: scan_id.to_string(),
        asset_type: "OS".to_string(),
        name: os.os_name.clone(),
        version: Some(os.os_version.clone()),
        purl: None,
        location: Some(location),
        metadata_json: serde_json::to_string(os).ok(),
    }]
}

fn probe_disk_encryption_unprivileged() -> (EncryptionStatus, String) {
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("manage-bde").args(["-status", "C:"]).output() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let combined = format!("{stdout}\n{stderr}");
            let (status, detail) = parse_windows_bitlocker_output(&combined);
            if status != EncryptionStatus::RequiresElevation && status != EncryptionStatus::Unknown {
                return (status, detail);
            }
            // Fallback: read Windows Shell BitLocker protection extended property without admin prompt
            if let Ok(shell_out) = Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(New-Object -ComObject Shell.Application).NameSpace('C:\\').Self.ExtendedProperty('System.Volume.BitLockerProtection')",
                ])
                .output()
            {
                let shell_val = String::from_utf8_lossy(&shell_out.stdout).trim().to_string();
                match shell_val.as_str() {
                    "1" | "3" | "6" => {
                        return (
                            EncryptionStatus::Enabled,
                            format!("BitLocker protection enabled (Shell property={shell_val})"),
                        );
                    }
                    "2" | "4" | "5" => {
                        return (
                            EncryptionStatus::Disabled,
                            format!("BitLocker protection off/suspended (Shell property={shell_val})"),
                        );
                    }
                    _ => {}
                }
            }
            return (status, detail);
        }
        (
            EncryptionStatus::RequiresElevation,
            "manage-bde unavailable without elevation".to_string(),
        )
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("fdesetup").arg("status").output() {
            let stdout = String::from_utf8_lossy(&out.stdout).to_string();
            if stdout.contains("FileVault is On") {
                return (EncryptionStatus::Enabled, stdout.trim().to_string());
            }
            if stdout.contains("FileVault is Off") {
                return (EncryptionStatus::Disabled, stdout.trim().to_string());
            }
        }
        (
            EncryptionStatus::Unknown,
            "fdesetup status unavailable".to_string(),
        )
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("lsblk").args(["-o", "NAME,TYPE,FSTYPE", "-J"]).output() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if stdout.contains("crypt") || stdout.contains("crypto_LUKS") {
                return (
                    EncryptionStatus::Enabled,
                    "LUKS/dm-crypt volume detected".to_string(),
                );
            }
            if out.status.success() {
                return (
                    EncryptionStatus::Disabled,
                    "No dm-crypt/LUKS block device detected".to_string(),
                );
            }
        }
        (
            EncryptionStatus::Unknown,
            "lsblk unavailable".to_string(),
        )
    }
}

pub fn parse_windows_bitlocker_output(output: &str) -> (EncryptionStatus, String) {
    let lower = output.to_ascii_lowercase();
    if lower.contains("access is denied")
        || lower.contains("resource was denied")
        || lower.contains("administrative rights")
        || lower.contains("requires elevation")
    {
        return (
            EncryptionStatus::RequiresElevation,
            "BitLocker query requires administrative rights".to_string(),
        );
    }
    if lower.contains("protection on") || lower.contains("fully encrypted") {
        return (
            EncryptionStatus::Enabled,
            "BitLocker protection is enabled on C:".to_string(),
        );
    }
    if lower.contains("protection off") || lower.contains("fully decrypted") {
        return (
            EncryptionStatus::Disabled,
            "BitLocker protection is disabled on C:".to_string(),
        );
    }
    (
        EncryptionStatus::Unknown,
        "Unable to determine BitLocker state".to_string(),
    )
}

fn probe_firewall_unprivileged() -> (FirewallStatus, String) {
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("netsh")
            .args(["advfirewall", "show", "allprofiles", "state"])
            .output()
        {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                return parse_windows_firewall_output(&stdout);
            }
        }
        (
            FirewallStatus::Unknown,
            "netsh advfirewall state unavailable".to_string(),
        )
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("/usr/libexec/ApplicationFirewall/socketfilterfw")
            .arg("--getglobalstate")
            .output()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if stdout.contains("enabled") {
                return (FirewallStatus::Enabled, stdout.trim().to_string());
            }
            if stdout.contains("disabled") {
                return (FirewallStatus::Disabled, stdout.trim().to_string());
            }
        }
        (
            FirewallStatus::Unknown,
            "socketfilterfw status unavailable".to_string(),
        )
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("ufw").arg("status").output() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if stdout.contains("Status: active") {
                return (FirewallStatus::Enabled, "ufw active".to_string());
            }
            if stdout.contains("Status: inactive") {
                return (FirewallStatus::Disabled, "ufw inactive".to_string());
            }
        }
        (
            FirewallStatus::RequiresElevation,
            "Firewall check requires elevation on Linux".to_string(),
        )
    }
}

pub fn parse_windows_firewall_output(output: &str) -> (FirewallStatus, String) {
    let mut on_count = 0usize;
    let mut off_count = 0usize;
    for line in output.lines() {
        let trimmed = line.trim().to_ascii_lowercase();
        if trimmed.starts_with("state") {
            if trimmed.ends_with("on") {
                on_count += 1;
            } else if trimmed.ends_with("off") {
                off_count += 1;
            }
        }
    }
    match (on_count, off_count) {
        (on, 0) if on > 0 => (
            FirewallStatus::Enabled,
            format!("All {on} Windows Firewall profiles enabled"),
        ),
        (0, off) if off > 0 => (
            FirewallStatus::Disabled,
            format!("All {off} Windows Firewall profiles disabled"),
        ),
        (on, off) if on > 0 && off > 0 => (
            FirewallStatus::PartiallyDisabled,
            format!("{on} firewall profiles ON, {off} profiles OFF"),
        ),
        _ => (
            FirewallStatus::Unknown,
            "Unable to parse firewall profile states".to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockElevatedProvider {
        payload: ElevatedOsTelemetry,
    }

    impl ElevatedTelemetryProvider for MockElevatedProvider {
        fn collect_elevated(&self) -> AppResult<ElevatedOsTelemetry> {
            Ok(self.payload.clone())
        }
    }

    #[test]
    fn test_elevated_telemetry_mock_injection() {
        let mock = MockElevatedProvider {
            payload: ElevatedOsTelemetry {
                disk_encryption: EncryptionStatus::Disabled,
                encryption_detail: "LUKS not active on /dev/nvme0n1".to_string(),
                firewall_status: FirewallStatus::Disabled,
                firewall_detail: "ufw inactive".to_string(),
                sudoers_nopasswd_entries: vec!["alice ALL=(ALL) NOPASSWD: ALL".to_string()],
            },
        };

        let telemetry = collect_os_telemetry(Some(&mock)).expect("collect os telemetry");
        assert_eq!(telemetry.disk_encryption, EncryptionStatus::Disabled);
        assert_eq!(telemetry.firewall_status, FirewallStatus::Disabled);
        assert_eq!(telemetry.sudoers_nopasswd_entries.len(), 1);
    }

    #[test]
    fn test_windows_bitlocker_and_firewall_parsers() {
        let bitlocker_denied = "ERROR: An error occurred (code 0x80070005): Access is denied.";
        assert_eq!(
            parse_windows_bitlocker_output(bitlocker_denied).0,
            EncryptionStatus::RequiresElevation
        );
        let bitlocker_win11_denied = "ERROR: An attempt to access a required resource was denied.\nCheck that you have administrative rights on the computer.";
        assert_eq!(
            parse_windows_bitlocker_output(bitlocker_win11_denied).0,
            EncryptionStatus::RequiresElevation
        );

        let bitlocker_on = "Conversion Status: Fully Encrypted\nProtection Status: Protection On";
        assert_eq!(
            parse_windows_bitlocker_output(bitlocker_on).0,
            EncryptionStatus::Enabled
        );

        let fw_partial = "Domain Profile Settings:\nState ON\nPublic Profile Settings:\nState OFF";
        assert_eq!(
            parse_windows_firewall_output(fw_partial).0,
            FirewallStatus::PartiallyDisabled
        );
    }
}
