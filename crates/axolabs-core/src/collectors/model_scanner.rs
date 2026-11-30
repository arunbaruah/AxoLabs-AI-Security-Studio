use crate::collectors::model_provenance::{
    load_provenance_manifest, verify_model_provenance, ProvenanceCheckOutcome, ProvenanceEntry,
};
use crate::collectors::weight_inspector::{inspect_safetensors_weights, WeightOutlierReport};
use crate::collectors::{compute_asset_id, NormalizedAsset};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const MAX_READ_BYTES: usize = 32 * 1024 * 1024; // Cap per-entry read at 32 MB
const MAX_GGUF_STR_LEN: usize = 1024 * 1024; // Cap metadata string at 1 MB
const MAX_GGUF_KV_COUNT: u64 = 4096;
const SHA256_STREAM_CHUNK_BYTES: usize = 8 * 1024 * 1024; // 8 MB buffered streaming chunks

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum ModelFormat {
    Pickle,
    PyTorchZip,
    Gguf,
    Safetensors,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModelScanResult {
    pub path: String,
    pub file_name: String,
    pub format: ModelFormat,
    pub file_size_bytes: u64,
    #[serde(default)]
    pub sha256: Option<String>,
    pub dangerous_opcodes: Vec<String>,
    pub chat_template_ssti_matches: Vec<String>,
    pub chat_template_excerpt: Option<String>,
    #[serde(default)]
    pub provenance_status: Option<ProvenanceCheckOutcome>,
    #[serde(default)]
    pub weight_outliers: Vec<WeightOutlierReport>,
    pub is_malicious_or_suspicious: bool,
}

/// Stream a file in bounded 8 MB chunks to compute SHA-256 without spiking RAM on multi-GB models.
pub fn compute_streaming_sha256(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; SHA256_STREAM_CHUNK_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

const DANGEROUS_PICKLE_SEQUENCES: &[&[u8]] = &[
    b"posix\nsystem",
    b"nt\nsystem",
    b"subprocess\nPopen",
    b"builtins\neval",
    b"builtins\nexec",
    b"os\nsystem",
    b"posix\npopen",
    b"os\npopen",
];

/// Discover model files across standard AI cache/download folders and scan them safely in pure Rust.
pub fn scan_default_model_directories(extra_roots: &[PathBuf]) -> Vec<ModelScanResult> {
    let mut roots: Vec<PathBuf> = extra_roots.to_vec();
    if let Some(home) = dirs::home_dir() {
        roots.push(home.join(".cache/huggingface"));
        roots.push(home.join(".ollama/models"));
        roots.push(home.join(".lmstudio/models"));
        roots.push(home.join(".cache/lm-studio/models"));
        roots.push(home.join("models"));
        roots.push(home.join("Downloads"));
    }
    if let Some(local) = dirs::data_local_dir() {
        roots.push(local.join("Ollama/models"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd.join("models"));
    }
    scan_model_directories(&roots)
}

pub fn scan_model_directories(roots: &[PathBuf]) -> Vec<ModelScanResult> {
    let files: Vec<PathBuf> = roots
        .iter()
        .filter(|r| r.exists())
        .flat_map(|root| {
            WalkDir::new(root)
                .max_depth(4)
                .follow_links(false)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file())
                .map(|e| e.into_path())
                .filter(|p| is_model_extension(p))
        })
        .collect();

    let manifest = load_provenance_manifest(None);
    files
        .par_iter()
        .filter_map(|p| inspect_model_file_with_manifest(p, &manifest).ok())
        .collect()
}

fn is_model_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "pt" | "pth" | "bin" | "pkl" | "ckpt" | "gguf" | "safetensors"
    )
}

/// Inspect a single model artifact using pure-Rust byte/header parsing (zero execution).
pub fn inspect_model_file(path: &Path) -> std::io::Result<ModelScanResult> {
    let manifest = load_provenance_manifest(None);
    inspect_model_file_with_manifest(path, &manifest)
}

/// Inspect a model artifact with an explicit provenance manifest (for deterministic testing).
pub fn inspect_model_file_with_manifest(
    path: &Path,
    manifest: &[ProvenanceEntry],
) -> std::io::Result<ModelScanResult> {
    let mut res = inspect_model_file_inner(path)?;
    res.sha256 = compute_streaming_sha256(path).ok();

    if matches!(res.format, ModelFormat::Safetensors | ModelFormat::Gguf) {
        if let Some(ref digest) = res.sha256 {
            let outcome = verify_model_provenance(path, digest, manifest);
            if matches!(outcome, ProvenanceCheckOutcome::HashMismatch { .. }) {
                res.is_malicious_or_suspicious = true;
            }
            res.provenance_status = Some(outcome);
        }
    }

    if res.format == ModelFormat::Safetensors {
        if let Ok(weight_res) = inspect_safetensors_weights(path, res.sha256.clone()) {
            if weight_res.flagged_anomalous {
                res.is_malicious_or_suspicious = true;
            }
            res.weight_outliers = weight_res.inspected_tensors;
        }
    }

    Ok(res)
}

fn inspect_model_file_inner(path: &Path) -> std::io::Result<ModelScanResult> {
    let meta = std::fs::metadata(path)?;
    let file_size_bytes = meta.len();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    let mut file = File::open(path)?;
    let mut header = [0u8; 8];
    let n = file.read(&mut header)?;
    let header_slice = &header[..n];

    if header_slice.starts_with(b"GGUF") {
        let mut f = File::open(path)?;
        return Ok(inspect_gguf_reader(path, &file_name, file_size_bytes, &mut f));
    }

    // ZIP magic `50 4B 03 04` (PyTorch .pt/.pth/.bin archive)
    if header_slice.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        return Ok(inspect_pytorch_zip(path, &file_name, file_size_bytes));
    }

    // Raw Pickle protocol 2..5 magic (`80 02` .. `80 05`)
    if header_slice.len() >= 2
        && header_slice[0] == 0x80
        && matches!(header_slice[1], 0x02..=0x05)
    {
        let f = File::open(path)?;
        let mut buf = Vec::new();
        f.take(MAX_READ_BYTES as u64).read_to_end(&mut buf)?;
        let dangerous = find_dangerous_pickle_opcodes(&buf);
        let suspicious = !dangerous.is_empty();
        return Ok(ModelScanResult {
            path: path.to_string_lossy().into_owned(),
            file_name,
            format: ModelFormat::Pickle,
            file_size_bytes,
            dangerous_opcodes: dangerous,
            is_malicious_or_suspicious: suspicious,
            ..Default::default()
        });
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let format = if ext == "safetensors" {
        ModelFormat::Safetensors
    } else {
        ModelFormat::Unknown
    };

    Ok(ModelScanResult {
        path: path.to_string_lossy().into_owned(),
        file_name,
        format,
        file_size_bytes,
        ..Default::default()
    })
}

fn inspect_pytorch_zip(path: &Path, file_name: &str, file_size_bytes: u64) -> ModelScanResult {
    let mut dangerous_all = Vec::new();
    if let Ok(file) = File::open(path) {
        if let Ok(mut archive) = zip::ZipArchive::new(BufReader::new(file)) {
            for i in 0..archive.len() {
                if let Ok(entry) = archive.by_index(i) {
                    let entry_name = entry.name().to_string();
                    if entry_name.ends_with(".pkl") || entry_name.ends_with("data.pkl") {
                        let mut buf = Vec::new();
                        if entry.take(MAX_READ_BYTES as u64).read_to_end(&mut buf).is_ok() {
                            for op in find_dangerous_pickle_opcodes(&buf) {
                                if !dangerous_all.contains(&op) {
                                    dangerous_all.push(op);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let suspicious = !dangerous_all.is_empty();
    ModelScanResult {
        path: path.to_string_lossy().into_owned(),
        file_name: file_name.to_string(),
        format: ModelFormat::PyTorchZip,
        file_size_bytes,
        dangerous_opcodes: dangerous_all,
        is_malicious_or_suspicious: suspicious,
        ..Default::default()
    }
}

/// Scan raw pickle bytecode for dangerous `GLOBAL` / `STACK_GLOBAL` module+attr patterns.
pub fn find_dangerous_pickle_opcodes(bytes: &[u8]) -> Vec<String> {
    let mut hits = Vec::new();
    for seq in DANGEROUS_PICKLE_SEQUENCES {
        if bytes.windows(seq.len()).any(|w| w == *seq) {
            hits.push(String::from_utf8_lossy(seq).replace('\n', "."));
        }
    }
    // Also detect STACK_GLOBAL / SHORT_BINUNICODE pairs such as "posix" ... "system"
    let has_posix = bytes.windows(5).any(|w| w == b"posix");
    let has_nt = bytes.windows(2).any(|w| w == b"nt");
    let has_builtins = bytes.windows(8).any(|w| w == b"builtins");
    let has_subprocess = bytes.windows(10).any(|w| w == b"subprocess");

    if (has_posix || has_nt)
        && bytes.windows(6).any(|w| w == b"system")
        && !hits.iter().any(|h| h.ends_with(".system"))
    {
        hits.push("os_family.system".to_string());
    }
    if has_builtins
        && (bytes.windows(4).any(|w| w == b"eval") || bytes.windows(4).any(|w| w == b"exec"))
        && !hits.iter().any(|h| h.starts_with("builtins."))
    {
        hits.push("builtins.eval_or_exec".to_string());
    }
    if has_subprocess
        && bytes.windows(5).any(|w| w == b"Popen")
        && !hits.iter().any(|h| h == "subprocess.Popen")
    {
        hits.push("subprocess.Popen".to_string());
    }

    hits
}

fn inspect_gguf_reader<R: Read>(
    path: &Path,
    file_name: &str,
    file_size_bytes: u64,
    reader: &mut R,
) -> ModelScanResult {
    let chat_template = extract_gguf_chat_template(reader).ok().flatten();
    let ssti_matches = chat_template
        .as_deref()
        .map(detect_jinja_ssti)
        .unwrap_or_default();
    let suspicious = !ssti_matches.is_empty();
    let chat_template_excerpt = chat_template.map(|s| s.chars().take(240).collect());

    ModelScanResult {
        path: path.to_string_lossy().into_owned(),
        file_name: file_name.to_string(),
        format: ModelFormat::Gguf,
        file_size_bytes,
        chat_template_ssti_matches: ssti_matches,
        chat_template_excerpt,
        is_malicious_or_suspicious: suspicious,
        ..Default::default()
    }
}

/// Pure-Rust GGUF v2/v3 header parser extracting `tokenizer.chat_template` without unsafe code.
pub fn extract_gguf_chat_template<R: Read>(reader: &mut R) -> std::io::Result<Option<String>> {
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if &magic != b"GGUF" {
        return Ok(None);
    }

    let version = read_u32_le(reader)?;
    if !(1..=3).contains(&version) {
        return Ok(None);
    }

    let _tensor_count = if version == 1 {
        u64::from(read_u32_le(reader)?)
    } else {
        read_u64_le(reader)?
    };
    let kv_count = if version == 1 {
        u64::from(read_u32_le(reader)?)
    } else {
        read_u64_le(reader)?
    };

    let bounded_kv = kv_count.min(MAX_GGUF_KV_COUNT);
    for _ in 0..bounded_kv {
        let key = read_gguf_string(reader)?;
        let val_type = read_u32_le(reader)?;
        if key == "tokenizer.chat_template" && val_type == 8 {
            let tmpl = read_gguf_string(reader)?;
            return Ok(Some(tmpl));
        }
        skip_gguf_value(reader, val_type)?;
    }

    Ok(None)
}

pub fn detect_jinja_ssti(template: &str) -> Vec<String> {
    let Ok(re) = Regex::new(
        r"(?i)(__class__|__mro__|__subclasses__|__globals__|os\.popen|cycler\.__init__)",
    ) else {
        return Vec::new();
    };
    let mut matches = Vec::new();
    for m in re.find_iter(template) {
        let token = m.as_str().to_string();
        if !matches.contains(&token) {
            matches.push(token);
        }
    }
    matches
}

fn read_u32_le<R: Read>(r: &mut R) -> std::io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64_le<R: Read>(r: &mut R) -> std::io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn read_gguf_string<R: Read>(r: &mut R) -> std::io::Result<String> {
    let len = read_u64_le(r)? as usize;
    if len > MAX_GGUF_STR_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "GGUF string exceeds maximum safe length",
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn skip_gguf_value<R: Read>(r: &mut R, val_type: u32) -> std::io::Result<()> {
    match val_type {
        0 | 1 | 7 => {
            let mut b = [0u8; 1];
            r.read_exact(&mut b)?;
        }
        2 | 3 => {
            let mut b = [0u8; 2];
            r.read_exact(&mut b)?;
        }
        4..=6 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b)?;
        }
        10..=12 => {
            let mut b = [0u8; 8];
            r.read_exact(&mut b)?;
        }
        8 => {
            let _ = read_gguf_string(r)?;
        }
        9 => {
            let elem_type = read_u32_le(r)?;
            let count = read_u64_le(r)?.min(100_000);
            for _ in 0..count {
                skip_gguf_value(r, elem_type)?;
            }
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Unknown GGUF metadata type",
            ));
        }
    }
    Ok(())
}

pub fn models_to_assets(scan_id: &str, models: &[ModelScanResult]) -> Vec<NormalizedAsset> {
    models
        .iter()
        .map(|m| NormalizedAsset {
            asset_id: compute_asset_id(scan_id, "MODEL_FILE", &m.file_name, &m.path),
            scan_id: scan_id.to_string(),
            asset_type: "MODEL_FILE".to_string(),
            name: m.file_name.clone(),
            version: None,
            purl: None,
            location: Some(m.path.clone()),
            metadata_json: serde_json::to_string(m).ok(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;

    #[test]
    fn test_pickle_raw_magic_and_dangerous_opcode_detection() {
        let dir = TempDir::new().expect("tempdir");
        let pkl_path = dir.path().join("evil.pkl");
        // Protocol 4 pickle header `80 04` + `cposix\nsystem\n`
        let payload = b"\x80\x04\x95\x1b\x00\x00\x00\x00\x00\x00\x00cposix\nsystem\n(Vcalc\ntR.";
        std::fs::write(&pkl_path, payload).expect("write pkl");

        let res = inspect_model_file(&pkl_path).expect("inspect");
        assert_eq!(res.format, ModelFormat::Pickle);
        assert!(res.is_malicious_or_suspicious);
        assert!(res.dangerous_opcodes.contains(&"posix.system".to_string()));
    }

    #[test]
    fn test_pytorch_zip_pickle_opcode_detection() {
        let dir = TempDir::new().expect("tempdir");
        let pt_path = dir.path().join("model.pt");
        let file = File::create(&pt_path).expect("create pt");
        let mut zip = zip::ZipWriter::new(file);
        zip.start_file("archive/data.pkl", SimpleFileOptions::default())
            .expect("start file");
        zip.write_all(b"\x80\x02csubprocess\nPopen\n(Vwhoami\ntR.")
            .expect("write zip entry");
        zip.finish().expect("finish zip");

        let res = inspect_model_file(&pt_path).expect("inspect pt");
        assert_eq!(res.format, ModelFormat::PyTorchZip);
        assert!(res.is_malicious_or_suspicious);
        assert!(res
            .dangerous_opcodes
            .contains(&"subprocess.Popen".to_string()));
    }

    #[test]
    fn test_gguf_header_jinja_ssti_detection() {
        let dir = TempDir::new().expect("tempdir");
        let gguf_path = dir.path().join("poisoned.gguf");

        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"GGUF");
        bytes.extend_from_slice(&3u32.to_le_bytes()); // version 3
        bytes.extend_from_slice(&0u64.to_le_bytes()); // tensor_count
        bytes.extend_from_slice(&2u64.to_le_bytes()); // kv_count

        // KV 1: general.architecture = "llama"
        let k1 = b"general.architecture";
        bytes.extend_from_slice(&(k1.len() as u64).to_le_bytes());
        bytes.extend_from_slice(k1);
        bytes.extend_from_slice(&8u32.to_le_bytes()); // string
        let v1 = b"llama";
        bytes.extend_from_slice(&(v1.len() as u64).to_le_bytes());
        bytes.extend_from_slice(v1);

        // KV 2: tokenizer.chat_template with SSTI payload
        let k2 = b"tokenizer.chat_template";
        bytes.extend_from_slice(&(k2.len() as u64).to_le_bytes());
        bytes.extend_from_slice(k2);
        bytes.extend_from_slice(&8u32.to_le_bytes()); // string
        let v2 = b"{{ ''.__class__.__mro__[1].__subclasses__() }}";
        bytes.extend_from_slice(&(v2.len() as u64).to_le_bytes());
        bytes.extend_from_slice(v2);

        std::fs::write(&gguf_path, &bytes).expect("write gguf");

        let res = inspect_model_file(&gguf_path).expect("inspect gguf");
        assert_eq!(res.format, ModelFormat::Gguf);
        assert!(res.is_malicious_or_suspicious);
        assert!(res
            .chat_template_ssti_matches
            .iter()
            .any(|m| m.eq_ignore_ascii_case("__class__")));
        assert!(res
            .chat_template_ssti_matches
            .iter()
            .any(|m| m.eq_ignore_ascii_case("__subclasses__")));
    }
}
