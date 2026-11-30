use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const EMBEDDED_PROVENANCE_MANIFEST: &str =
    include_str!("../../../../src-tauri/rules/model_provenance.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceManifestFile {
    #[serde(default)]
    pub models: Vec<ProvenanceEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceEntry {
    pub model_id: String,
    pub family: String,
    pub publisher: String,
    #[serde(default)]
    pub filename_patterns: Vec<String>,
    #[serde(default)]
    pub repo_path_substrings: Vec<String>,
    pub expected_sha256: String,
    #[serde(default)]
    pub source_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status")]
pub enum ProvenanceCheckOutcome {
    VerifiedMatch {
        model_id: String,
        family: String,
        publisher: String,
        expected_sha256: String,
        actual_sha256: String,
    },
    HashMismatch {
        model_id: String,
        family: String,
        publisher: String,
        expected_sha256: String,
        actual_sha256: String,
    },
    Unregistered,
}

pub fn default_user_provenance_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".axolabs").join("model_provenance.json"))
}

/// Load bundled official provenance entries and merge user-defined overrides from `~/.axolabs/model_provenance.json`.
pub fn load_provenance_manifest(user_manifest_path: Option<&Path>) -> Vec<ProvenanceEntry> {
    let mut entries = serde_json::from_str::<ProvenanceManifestFile>(EMBEDDED_PROVENANCE_MANIFEST)
        .map(|m| m.models)
        .unwrap_or_default();

    let override_path = user_manifest_path
        .map(PathBuf::from)
        .or_else(default_user_provenance_path);

    if let Some(path) = override_path {
        if path.is_file() {
            if let Ok(raw) = std::fs::read_to_string(&path) {
                if let Ok(parsed) = serde_json::from_str::<ProvenanceManifestFile>(&raw) {
                    for custom in parsed.models {
                        if let Some(pos) = entries.iter().position(|e| e.model_id == custom.model_id)
                        {
                            entries[pos] = custom;
                        } else {
                            entries.push(custom);
                        }
                    }
                }
            }
        }
    }

    entries
}

/// Verify a model artifact's SHA-256 hash against the known-good provenance manifest.
pub fn verify_model_provenance(
    path: &Path,
    actual_sha256: &str,
    manifest: &[ProvenanceEntry],
) -> ProvenanceCheckOutcome {
    let file_name_lower = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let normalized_path_lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let actual_norm = actual_sha256.trim().to_ascii_lowercase();

    for entry in manifest {
        let filename_matches = entry
            .filename_patterns
            .iter()
            .any(|p| p.to_ascii_lowercase() == file_name_lower);
        if !filename_matches {
            continue;
        }
        if !entry.repo_path_substrings.is_empty() {
            let repo_matches = entry
                .repo_path_substrings
                .iter()
                .any(|sub| normalized_path_lower.contains(&sub.to_ascii_lowercase()));
            if !repo_matches {
                continue;
            }
        }

        let expected_norm = entry.expected_sha256.trim().to_ascii_lowercase();
        if actual_norm == expected_norm {
            return ProvenanceCheckOutcome::VerifiedMatch {
                model_id: entry.model_id.clone(),
                family: entry.family.clone(),
                publisher: entry.publisher.clone(),
                expected_sha256: expected_norm,
                actual_sha256: actual_norm,
            };
        } else {
            return ProvenanceCheckOutcome::HashMismatch {
                model_id: entry.model_id.clone(),
                family: entry.family.clone(),
                publisher: entry.publisher.clone(),
                expected_sha256: expected_norm,
                actual_sha256: actual_norm,
            };
        }
    }

    ProvenanceCheckOutcome::Unregistered
}
