use crate::collectors::{compute_asset_id, NormalizedAsset};
use crate::error::AppResult;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageAsset {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub purl: String,
    pub location: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserExtension {
    pub browser: String,
    pub extension_id: String,
    pub name: String,
    pub version: String,
    pub permissions: Vec<String>,
    pub host_permissions: Vec<String>,
    pub has_broad_host_access: bool,
    pub manifest_path: String,
}

/// Normalize an ecosystem, package name, and version to Package URL (PURL) format.
pub fn to_purl(ecosystem: &str, name: &str, version: &str) -> String {
    let eco = ecosystem.trim().to_ascii_lowercase();
    let clean_name = name.trim().to_ascii_lowercase().replace(' ', "-");
    let clean_ver = version.trim();
    if clean_ver.is_empty() || clean_ver == "unknown" {
        format!("pkg:{eco}/{clean_name}")
    } else {
        format!("pkg:{eco}/{clean_name}@{clean_ver}")
    }
}

/// Collect OS-installed applications, developer packages, and browser extensions.
pub fn collect_software_and_extensions(
    extra_lockfile_roots: &[PathBuf],
) -> AppResult<(Vec<PackageAsset>, Vec<BrowserExtension>)> {
    let mut packages = collect_os_packages();
    packages.extend(collect_dev_lockfile_packages(extra_lockfile_roots));

    // Deduplicate by (purl, location)
    let mut seen = HashSet::new();
    packages.retain(|p| seen.insert((p.purl.clone(), p.location.clone())));

    let extensions = collect_browser_extensions();
    Ok((packages, extensions))
}

pub fn software_to_assets(
    scan_id: &str,
    packages: &[PackageAsset],
    extensions: &[BrowserExtension],
) -> Vec<NormalizedAsset> {
    let mut assets = Vec::with_capacity(packages.len() + extensions.len());
    for pkg in packages {
        assets.push(NormalizedAsset {
            asset_id: compute_asset_id(scan_id, "PACKAGE", &pkg.name, &pkg.location),
            scan_id: scan_id.to_string(),
            asset_type: "PACKAGE".to_string(),
            name: pkg.name.clone(),
            version: Some(pkg.version.clone()),
            purl: Some(pkg.purl.clone()),
            location: Some(pkg.location.clone()),
            metadata_json: serde_json::to_string(pkg).ok(),
        });
    }
    for ext in extensions {
        assets.push(NormalizedAsset {
            asset_id: compute_asset_id(scan_id, "BROWSER_EXT", &ext.name, &ext.manifest_path),
            scan_id: scan_id.to_string(),
            asset_type: "BROWSER_EXT".to_string(),
            name: ext.name.clone(),
            version: Some(ext.version.clone()),
            purl: None,
            location: Some(ext.manifest_path.clone()),
            metadata_json: serde_json::to_string(ext).ok(),
        });
    }
    assets
}

fn collect_os_packages() -> Vec<PackageAsset> {
    let mut out = Vec::new();

    #[cfg(target_os = "windows")]
    {
        let keys = [
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        ];
        for key in keys {
            if let Ok(output) = Command::new("reg").args(["query", key, "/s"]).output() {
                if output.status.success() {
                    let text = String::from_utf8_lossy(&output.stdout);
                    out.extend(parse_windows_reg_uninstall(&text));
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = Command::new("dpkg-query")
            .args(["-W", "-f=${Package}\t${Version}\n"])
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                for line in text.lines() {
                    if let Some((name, ver)) = line.split_once('\t') {
                        out.push(PackageAsset {
                            ecosystem: "deb".to_string(),
                            name: name.to_string(),
                            version: ver.to_string(),
                            purl: to_purl("deb", name, ver),
                            location: "dpkg".to_string(),
                        });
                    }
                }
            }
        } else if let Ok(output) = Command::new("rpm")
            .args(["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                for line in text.lines() {
                    if let Some((name, ver)) = line.split_once('\t') {
                        out.push(PackageAsset {
                            ecosystem: "rpm".to_string(),
                            name: name.to_string(),
                            version: ver.to_string(),
                            purl: to_purl("rpm", name, ver),
                            location: "rpm".to_string(),
                        });
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("brew").args(["list", "--versions"]).output() {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                for line in text.lines() {
                    let mut parts = line.split_whitespace();
                    if let (Some(name), Some(ver)) = (parts.next(), parts.next()) {
                        out.push(PackageAsset {
                            ecosystem: "brew".to_string(),
                            name: name.to_string(),
                            version: ver.to_string(),
                            purl: to_purl("brew", name, ver),
                            location: "homebrew".to_string(),
                        });
                    }
                }
            }
        }
    }

    out
}

/// Parse `reg query ... /s` output from Windows Uninstall registry hives.
pub fn parse_windows_reg_uninstall(output: &str) -> Vec<PackageAsset> {
    let mut results = Vec::new();
    let mut current_key = String::new();
    let mut display_name: Option<String> = None;
    let mut display_version: Option<String> = None;

    let flush = |results: &mut Vec<PackageAsset>,
                 key: &str,
                 name: &mut Option<String>,
                 ver: &mut Option<String>| {
        if let Some(n) = name.take() {
            let v = ver.take().unwrap_or_else(|| "unknown".to_string());
            let purl = to_purl("windows", &n, &v);
            results.push(PackageAsset {
                ecosystem: "windows".to_string(),
                name: n,
                version: v,
                purl,
                location: key.to_string(),
            });
        } else {
            *ver = None;
        }
    };

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("HKEY_") {
            flush(
                &mut results,
                &current_key,
                &mut display_name,
                &mut display_version,
            );
            current_key = line.to_string();
            continue;
        }
        if let Some(rest) = line.strip_prefix("DisplayName") {
            if let Some(val) = rest.split("REG_SZ").nth(1) {
                let v = val.trim();
                if !v.is_empty() {
                    display_name = Some(v.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix("DisplayVersion") {
            if let Some(val) = rest.split("REG_SZ").nth(1) {
                let v = val.trim();
                if !v.is_empty() {
                    display_version = Some(v.to_string());
                }
            }
        }
    }
    flush(
        &mut results,
        &current_key,
        &mut display_name,
        &mut display_version,
    );
    results
}

/// Scan developer lockfiles (`Cargo.lock`, `package-lock.json`, `requirements.txt`) in bounded depth.
pub fn collect_dev_lockfile_packages(roots: &[PathBuf]) -> Vec<PackageAsset> {
    let mut search_roots: Vec<PathBuf> = roots.to_vec();
    if search_roots.is_empty() {
        if let Ok(cwd) = std::env::current_dir() {
            search_roots.push(cwd);
        }
    }

    let lockfiles: Vec<PathBuf> = search_roots
        .into_iter()
        .flat_map(|root| {
            WalkDir::new(root)
                .max_depth(3)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| {
                    let name = e.file_name().to_string_lossy();
                    name != "node_modules" && name != "target" && name != ".git"
                })
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file())
                .map(|e| e.into_path())
                .filter(|p| {
                    matches!(
                        p.file_name().and_then(|n| n.to_str()),
                        Some(
                            "Cargo.lock"
                                | "package-lock.json"
                                | "package.json"
                                | "requirements.txt"
                                | "pyproject.toml"
                        )
                    )
                })
        })
        .collect();

    lockfiles
        .par_iter()
        .flat_map(|path| parse_lockfile(path))
        .collect()
}

pub fn parse_lockfile(path: &Path) -> Vec<PackageAsset> {
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let loc = path.to_string_lossy().into_owned();
    match path.file_name().and_then(|n| n.to_str()) {
        Some("Cargo.lock") => parse_cargo_lock(&content, &loc),
        Some("package-lock.json") => parse_package_lock(&content, &loc),
        Some("package.json") => parse_package_json(&content, &loc),
        Some("requirements.txt") => parse_requirements_txt(&content, &loc),
        Some("pyproject.toml") => parse_pyproject_toml(&content, &loc),
        _ => Vec::new(),
    }
}

pub fn parse_cargo_lock(content: &str, location: &str) -> Vec<PackageAsset> {
    let mut pkgs = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<String> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            if let (Some(n), Some(v)) = (cur_name.take(), cur_ver.take()) {
                pkgs.push(PackageAsset {
                    ecosystem: "cargo".to_string(),
                    purl: to_purl("cargo", &n, &v),
                    name: n,
                    version: v,
                    location: location.to_string(),
                });
            }
            cur_name = None;
            cur_ver = None;
        } else if let Some(rest) = trimmed.strip_prefix("name = ") {
            cur_name = Some(rest.trim_matches('"').to_string());
        } else if let Some(rest) = trimmed.strip_prefix("version = ") {
            cur_ver = Some(rest.trim_matches('"').to_string());
        }
    }
    if let (Some(n), Some(v)) = (cur_name, cur_ver) {
        pkgs.push(PackageAsset {
            ecosystem: "cargo".to_string(),
            purl: to_purl("cargo", &n, &v),
            name: n,
            version: v,
            location: location.to_string(),
        });
    }
    pkgs
}

pub fn parse_package_lock(content: &str, location: &str) -> Vec<PackageAsset> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return Vec::new();
    };
    let mut pkgs = Vec::new();
    if let Some(packages) = val.get("packages").and_then(|v| v.as_object()) {
        for (key, meta) in packages {
            if key.is_empty() {
                continue;
            }
            let name = key.rsplit("node_modules/").next().unwrap_or(key);
            if let Some(ver) = meta.get("version").and_then(|v| v.as_str()) {
                pkgs.push(PackageAsset {
                    ecosystem: "npm".to_string(),
                    purl: to_purl("npm", name, ver),
                    name: name.to_string(),
                    version: ver.to_string(),
                    location: location.to_string(),
                });
            }
        }
    }
    pkgs
}

pub fn parse_requirements_txt(content: &str, location: &str) -> Vec<PackageAsset> {
    let mut pkgs = Vec::new();
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        let split_pair = line
            .split_once("==")
            .or_else(|| line.split_once(">="))
            .or_else(|| line.split_once("~="));
        if let Some((name, ver)) = split_pair {
            let clean_name = name.split('[').next().unwrap_or(name).trim();
            let clean_ver = ver
                .split([';', ','])
                .next()
                .unwrap_or(ver)
                .trim()
                .trim_start_matches(['=', '>', '<', '~', '^']);
            if !clean_ver.is_empty() {
                pkgs.push(PackageAsset {
                    ecosystem: "pypi".to_string(),
                    purl: to_purl("pypi", clean_name, clean_ver),
                    name: clean_name.to_string(),
                    version: clean_ver.to_string(),
                    location: location.to_string(),
                });
            }
        }
    }
    pkgs
}

pub fn parse_package_json(content: &str, location: &str) -> Vec<PackageAsset> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return Vec::new();
    };
    let mut pkgs = Vec::new();
    for section in ["dependencies", "devDependencies"] {
        if let Some(obj) = val.get(section).and_then(|v| v.as_object()) {
            for (name, ver_val) in obj {
                let Some(raw_ver) = ver_val.as_str() else {
                    continue;
                };
                let ver = raw_ver
                    .trim()
                    .trim_start_matches(['^', '~', '=', '>', '<'])
                    .split(' ')
                    .next()
                    .unwrap_or("")
                    .trim();
                if ver.is_empty() || ver == "*" || ver.eq_ignore_ascii_case("latest") {
                    continue;
                }
                pkgs.push(PackageAsset {
                    ecosystem: "npm".to_string(),
                    purl: to_purl("npm", name, ver),
                    name: name.clone(),
                    version: ver.to_string(),
                    location: location.to_string(),
                });
            }
        }
    }
    pkgs
}

pub fn parse_pyproject_toml(content: &str, location: &str) -> Vec<PackageAsset> {
    let mut pkgs = Vec::new();
    let mut in_project_deps = false;
    let mut in_poetry_deps = false;

    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            in_project_deps = false;
            in_poetry_deps = line.eq_ignore_ascii_case("[tool.poetry.dependencies]");
            continue;
        }
        if line.starts_with("dependencies") && line.contains('[') {
            in_project_deps = true;
            if let Some(after) = line.split_once('[').map(|(_, r)| r) {
                for seg in after.trim_end_matches(']').split(',') {
                    let spec = seg.trim().trim_matches('"').trim_matches('\'');
                    if !spec.is_empty() {
                        pkgs.extend(parse_requirements_txt(spec, location));
                    }
                }
            }
            if line.ends_with(']') {
                in_project_deps = false;
            }
            continue;
        }
        if in_project_deps {
            if line.starts_with(']') {
                in_project_deps = false;
                continue;
            }
            let spec = line
                .trim_end_matches(']')
                .trim_end_matches(',')
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if !spec.is_empty() {
                pkgs.extend(parse_requirements_txt(spec, location));
            }
            if line.contains(']') {
                in_project_deps = false;
            }
            continue;
        }
        if in_poetry_deps {
            if let Some((k, v)) = line.split_once('=') {
                let name = k.trim().trim_matches('"').trim_matches('\'');
                if name.eq_ignore_ascii_case("python") {
                    continue;
                }
                let raw_ver = v
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .trim_start_matches(['^', '~', '=', '>', '<'])
                    .trim();
                if !raw_ver.is_empty() && !raw_ver.starts_with('{') && raw_ver != "*" {
                    pkgs.push(PackageAsset {
                        ecosystem: "pypi".to_string(),
                        purl: to_purl("pypi", name, raw_ver),
                        name: name.to_string(),
                        version: raw_ver.to_string(),
                        location: location.to_string(),
                    });
                }
            }
        }
    }
    pkgs
}

fn collect_browser_extensions() -> Vec<BrowserExtension> {
    let mut roots: Vec<(&str, PathBuf)> = Vec::new();

    if let Some(local) = dirs::data_local_dir() {
        roots.push(("chrome", local.join("Google/Chrome/User Data")));
        roots.push(("edge", local.join("Microsoft/Edge/User Data")));
    }
    if let Some(config) = dirs::config_dir() {
        roots.push(("chrome", config.join("google-chrome")));
        roots.push(("firefox", config.join("Mozilla/Firefox/Profiles")));
    }

    let manifest_paths: Vec<(String, PathBuf)> = roots
        .into_iter()
        .filter(|(_, p)| p.exists())
        .flat_map(|(browser, root)| {
            WalkDir::new(root)
                .max_depth(5)
                .follow_links(false)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_type().is_file()
                        && e.file_name() == "manifest.json"
                        && e.path().to_string_lossy().contains("Extensions")
                })
                .map(move |e| (browser.to_string(), e.into_path()))
        })
        .collect();

    manifest_paths
        .par_iter()
        .filter_map(|(browser, path)| {
            let content = std::fs::read_to_string(path).ok()?;
            let ext_id = path
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "unknown".to_string());
            parse_extension_manifest_json(
                browser,
                &ext_id,
                &content,
                &path.to_string_lossy(),
            )
        })
        .collect()
}

/// Resolve WebExtension `__MSG_<key>__` localized names via `_locales/<locale>/messages.json`.
pub fn resolve_extension_i18n_name(
    raw_name: &str,
    ext_dir: Option<&Path>,
    default_locale: Option<&str>,
) -> String {
    let trimmed = raw_name.trim();
    let Some(dir) = ext_dir else {
        return trimmed.to_string();
    };
    if trimmed.len() <= 8 || !trimmed.starts_with("__MSG_") || !trimmed.ends_with("__") {
        return trimmed.to_string();
    }
    let key = &trimmed[6..trimmed.len() - 2];
    let locales_dir = dir.join("_locales");
    if !locales_dir.is_dir() {
        return trimmed.to_string();
    }

    let mut candidates: Vec<String> = Vec::new();
    if let Some(loc) = default_locale.filter(|l| !l.trim().is_empty()) {
        candidates.push(loc.trim().to_string());
    }
    for fallback in ["en", "en_US", "en_GB"] {
        if !candidates.iter().any(|c| c.eq_ignore_ascii_case(fallback)) {
            candidates.push(fallback.to_string());
        }
    }
    if let Ok(entries) = std::fs::read_dir(&locales_dir) {
        for entry in entries.filter_map(|e| e.ok()) {
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                let loc = entry.file_name().to_string_lossy().into_owned();
                if !candidates.iter().any(|c| c.eq_ignore_ascii_case(&loc)) {
                    candidates.push(loc);
                }
            }
        }
    }

    for loc in candidates {
        let msg_path = locales_dir.join(&loc).join("messages.json");
        let Ok(raw_json) = std::fs::read_to_string(&msg_path) else {
            continue;
        };
        let clean_json = raw_json.trim_start_matches('\u{feff}');
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(clean_json)
        else {
            continue;
        };
        for (k, v) in map {
            if k.eq_ignore_ascii_case(key) {
                if let Some(msg) = v.get("message").and_then(|m| m.as_str()) {
                    let resolved = msg.trim();
                    if !resolved.is_empty() {
                        return resolved.to_string();
                    }
                }
            }
        }
    }

    trimmed.to_string()
}

/// Parse a Chromium/Firefox WebExtension `manifest.json` and detect overly broad permissions.
pub fn parse_extension_manifest_json(
    browser: &str,
    extension_id: &str,
    content: &str,
    manifest_path: &str,
) -> Option<BrowserExtension> {
    let val: serde_json::Value = serde_json::from_str(content.trim_start_matches('\u{feff}')).ok()?;
    let raw_name = val
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(extension_id);
    let default_locale = val.get("default_locale").and_then(|v| v.as_str());
    let ext_dir = Path::new(manifest_path).parent();
    let name = resolve_extension_i18n_name(raw_name, ext_dir, default_locale);
    let version = val
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("0.0.0")
        .to_string();

    let extract_str_array = |field: &str| -> Vec<String> {
        val.get(field)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };

    let permissions = extract_str_array("permissions");
    let mut host_permissions = extract_str_array("host_permissions");
    // MV2 puts host match patterns inside `permissions`
    for p in &permissions {
        if p.contains("://") || p == "<all_urls>" {
            host_permissions.push(p.clone());
        }
    }

    let has_broad_host_access = host_permissions.iter().any(|p| {
        matches!(
            p.as_str(),
            "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*"
        )
    });

    Some(BrowserExtension {
        browser: browser.to_string(),
        extension_id: extension_id.to_string(),
        name,
        version,
        permissions,
        host_permissions,
        has_broad_host_access,
        manifest_path: manifest_path.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_purl_normalization() {
        assert_eq!(
            to_purl("PyPI", "LangChain", "0.1.10"),
            "pkg:pypi/langchain@0.1.10"
        );
        assert_eq!(
            to_purl("npm", "mcp-remote", "0.1.15"),
            "pkg:npm/mcp-remote@0.1.15"
        );
    }

    #[test]
    fn test_lockfile_parsers() {
        let reqs = "langchain==0.1.10\n# comment\nopenai[datalib]==1.50.0 ; python_version >= '3.10'\n";
        let parsed = parse_requirements_txt(reqs, "/app/requirements.txt");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].purl, "pkg:pypi/langchain@0.1.10");
        assert_eq!(parsed[1].purl, "pkg:pypi/openai@1.50.0");

        let pkg_lock = r#"{
          "packages": {
            "": { "version": "1.0.0" },
            "node_modules/mcp-remote": { "version": "0.1.14" }
          }
        }"#;
        let npm_pkgs = parse_package_lock(pkg_lock, "/app/package-lock.json");
        assert_eq!(npm_pkgs.len(), 1);
        assert_eq!(npm_pkgs[0].purl, "pkg:npm/mcp-remote@0.1.14");
    }

    #[test]
    fn test_browser_extension_broad_host_flagging() {
        let manifest = r#"{
          "manifest_version": 3,
          "name": "AI Sidebar Helper",
          "version": "1.2.0",
          "permissions": ["storage", "tabs"],
          "host_permissions": ["<all_urls>"]
        }"#;
        let ext = parse_extension_manifest_json("chrome", "abcdef", manifest, "/ext/manifest.json")
            .expect("valid manifest");
        assert!(ext.has_broad_host_access);
        assert_eq!(ext.name, "AI Sidebar Helper");
    }

    #[test]
    fn test_browser_extension_i18n_name_resolution() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let loc_en_us = dir.path().join("_locales/en_US");
        std::fs::create_dir_all(&loc_en_us).expect("mkdir locales");
        std::fs::write(
            loc_en_us.join("messages.json"),
            r#"{"ExtensionName": {"message": "Google Docs Offline"}, "app_desc": {"message": "Edit offline"}}"#,
        )
        .expect("write messages.json");

        let manifest_path = dir.path().join("manifest.json");
        let manifest = r#"{
          "manifest_version": 3,
          "name": "__MSG_extensionname__",
          "version": "1.112.1",
          "host_permissions": ["<all_urls>"]
        }"#;
        let ext = parse_extension_manifest_json(
            "chrome",
            "ghbmnnjooekpmoecnnnilnnbdlolhkhi",
            manifest,
            &manifest_path.to_string_lossy(),
        )
        .expect("valid manifest");
        assert_eq!(ext.name, "Google Docs Offline");
        assert!(ext.has_broad_host_access);
    }

    #[test]
    fn test_windows_registry_uninstall_parser() {
        let reg_out = r#"
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Ollama
    DisplayName    REG_SZ    Ollama
    DisplayVersion    REG_SZ    0.1.32
"#;
        let pkgs = parse_windows_reg_uninstall(reg_out);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].purl, "pkg:windows/ollama@0.1.32");
    }
}
