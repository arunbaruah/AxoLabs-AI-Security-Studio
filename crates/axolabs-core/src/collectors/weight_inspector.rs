use crate::collectors::model_provenance::{
    load_provenance_manifest, verify_model_provenance, ProvenanceCheckOutcome,
};
use crate::collectors::model_scanner::compute_streaming_sha256;
use memmap2::{Mmap, MmapOptions};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

const MAX_SAFETENSORS_HEADER_BYTES: u64 = 100 * 1024 * 1024;
const OUTLIER_ZSCORE_THRESHOLD: f64 = 8.0;
const CRITICAL_ZSCORE_THRESHOLD: f64 = 15.0;
const MAX_CLUSTER_COUNT: usize = 32;
const MAX_CLUSTER_FRACTION: f64 = 0.005; // < 0.5% of layer neurons
const NORMAL_P95_Z_CAP: f64 = 5.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TensorDtype {
    F32,
    F16,
    BF16,
}

impl TensorDtype {
    fn from_safetensors_str(s: &str) -> Option<Self> {
        match s {
            "F32" => Some(Self::F32),
            "F16" => Some(Self::F16),
            "BF16" => Some(Self::BF16),
            _ => None,
        }
    }

    fn byte_size(self) -> usize {
        match self {
            Self::F32 => 4,
            Self::F16 | Self::BF16 => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MlpProjectionKind {
    DownProj,
    GateProj,
    UpProj,
}

impl MlpProjectionKind {
    fn is_column_major_neurons(self) -> bool {
        // down_proj is [hidden_dim, intermediate_dim]; columns index the intermediate neurons.
        // gate_proj / up_proj are [intermediate_dim, hidden_dim]; rows index the neurons.
        matches!(self, Self::DownProj)
    }

    fn triggers_outlier_finding(self) -> bool {
        matches!(self, Self::DownProj | Self::GateProj)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetensorsTensorMeta {
    pub name: String,
    pub dtype: TensorDtype,
    pub shape: Vec<usize>,
    pub data_offsets: [u64; 2],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeightOutlierReport {
    pub tensor_name: String,
    pub projection_kind: MlpProjectionKind,
    pub layer_index: u32,
    pub total_neurons: usize,
    pub outlier_neuron_count: usize,
    pub max_robust_zscore: f64,
    pub median_norm: f64,
    pub mad_norm: f64,
    pub top_outlier_indices: Vec<usize>,
    pub anomalous: bool,
    pub recommended_severity: String,
    pub scan_duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShardScanSummary {
    pub file_name: String,
    pub file_path: String,
    pub file_size_bytes: u64,
    pub sha256: String,
    pub provenance_status: ProvenanceCheckOutcome,
    pub contains_final_layer: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelWeightInspectionResult {
    pub file_path: String,
    pub sha256: Option<String>,
    #[serde(default)]
    pub provenance_status: Option<ProvenanceCheckOutcome>,
    pub final_layer_index: Option<u32>,
    #[serde(default)]
    pub is_sharded_directory: bool,
    #[serde(default)]
    pub shard_count: usize,
    #[serde(default)]
    pub final_layer_shard: Option<String>,
    #[serde(default)]
    pub shards: Vec<ShardScanSummary>,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub inspected_tensors: Vec<WeightOutlierReport>,
    pub flagged_anomalous: bool,
    pub scan_duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TensorWeightDiff {
    pub tensor_name: String,
    pub projection_kind: MlpProjectionKind,
    pub layer_index: u32,
    pub total_neurons: usize,
    pub modified_neuron_count: usize,
    pub max_delta_l2: f64,
    pub max_delta_zscore: f64,
    pub top_modified_indices: Vec<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelWeightDiffResult {
    pub clean_path: String,
    pub suspect_path: String,
    pub final_layer_index: Option<u32>,
    #[serde(default)]
    pub clean_shard_count: usize,
    #[serde(default)]
    pub suspect_shard_count: usize,
    #[serde(default)]
    pub final_layer_shard: Option<String>,
    #[serde(default)]
    pub shards: Vec<ShardScanSummary>,
    pub tensor_diffs: Vec<TensorWeightDiff>,
    pub total_modified_neurons: usize,
    pub primary_modified_indices: Vec<usize>,
    pub suspicious_tampering_detected: bool,
    pub scan_duration_ms: u64,
}

#[derive(Debug, Deserialize)]
struct SafetensorsIndexFile {
    #[serde(default)]
    weight_map: HashMap<String, String>,
}

struct MappedSafetensors {
    mmap: Mmap,
    data_base: usize,
    tensors: BTreeMap<String, SafetensorsTensorMeta>,
}

fn parse_safetensors_header_bytes(
    header_bytes: &[u8],
    path: &Path,
) -> Result<BTreeMap<String, SafetensorsTensorMeta>, String> {
    let raw_map: HashMap<String, serde_json::Value> = serde_json::from_slice(header_bytes)
        .map_err(|e| format!("Invalid safetensors JSON header in {}: {e}", path.display()))?;

    let mut tensors = BTreeMap::new();
    for (name, val) in raw_map {
        if name == "__metadata__" {
            continue;
        }
        let Some(obj) = val.as_object() else {
            continue;
        };
        let Some(dtype_str) = obj.get("dtype").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(dtype) = TensorDtype::from_safetensors_str(dtype_str) else {
            continue;
        };
        let Some(shape_arr) = obj.get("shape").and_then(|v| v.as_array()) else {
            continue;
        };
        let mut shape = Vec::with_capacity(shape_arr.len());
        let mut valid_shape = true;
        for dim in shape_arr {
            if let Some(d) = dim.as_u64() {
                shape.push(d as usize);
            } else {
                valid_shape = false;
                break;
            }
        }
        if !valid_shape {
            continue;
        }
        let Some(offsets) = obj.get("data_offsets").and_then(|v| v.as_array()) else {
            continue;
        };
        if offsets.len() != 2 {
            continue;
        }
        let (Some(start), Some(end)) = (offsets[0].as_u64(), offsets[1].as_u64()) else {
            continue;
        };
        tensors.insert(
            name.clone(),
            SafetensorsTensorMeta {
                name,
                dtype,
                shape,
                data_offsets: [start, end],
            },
        );
    }
    Ok(tensors)
}

fn read_safetensors_header_only(
    path: &Path,
) -> Result<BTreeMap<String, SafetensorsTensorMeta>, String> {
    let mut file = File::open(path).map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?;
    if meta.len() < 8 {
        return Err(format!("File too small to be valid safetensors: {}", path.display()));
    }
    let mut len_buf = [0u8; 8];
    file.read_exact(&mut len_buf)
        .map_err(|e| format!("Failed reading header length of {}: {e}", path.display()))?;
    let header_len = u64::from_le_bytes(len_buf);
    if header_len == 0 || header_len > MAX_SAFETENSORS_HEADER_BYTES || 8 + header_len > meta.len() {
        return Err(format!(
            "Invalid safetensors header length {header_len} in {}",
            path.display()
        ));
    }
    let mut header_bytes = vec![0u8; header_len as usize];
    file.read_exact(&mut header_bytes)
        .map_err(|e| format!("Failed reading JSON header of {}: {e}", path.display()))?;
    parse_safetensors_header_bytes(&header_bytes, path)
}

fn open_mapped_safetensors(path: &Path) -> Result<MappedSafetensors, String> {
    let file = File::open(path).map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to stat {}: {e}", path.display()))?;
    if meta.len() < 8 {
        return Err(format!("File too small to be valid safetensors: {}", path.display()));
    }

    // SAFETY: Read-only mmap of an immutable checkpoint file for bounds-checked slice reads.
    let mmap = unsafe {
        MmapOptions::new()
            .map(&file)
            .map_err(|e| format!("mmap failed for {}: {e}", path.display()))?
    };

    let header_len = u64::from_le_bytes(mmap[0..8].try_into().map_err(|_| "Bad header".to_string())?);
    if header_len == 0 || header_len > MAX_SAFETENSORS_HEADER_BYTES {
        return Err(format!(
            "Invalid safetensors header length {header_len} in {}",
            path.display()
        ));
    }
    let header_end = 8usize
        .checked_add(header_len as usize)
        .ok_or_else(|| "Header length overflow".to_string())?;
    if header_end > mmap.len() {
        return Err(format!(
            "Truncated safetensors header in {} (expected {header_end} bytes, got {})",
            path.display(),
            mmap.len()
        ));
    }

    let tensors = parse_safetensors_header_bytes(&mmap[8..header_end], path)?;

    Ok(MappedSafetensors {
        mmap,
        data_base: header_end,
        tensors,
    })
}

fn classify_mlp_tensor(name: &str, layer_re: &Regex) -> Option<(u32, MlpProjectionKind)> {
    let caps = layer_re.captures(name)?;
    let layer_idx: u32 = caps.get(1)?.as_str().parse().ok()?;
    let lower = name.to_ascii_lowercase();

    let kind = if lower.contains("down_proj")
        || lower.contains("ffn_down")
        || lower.contains("feed_forward.w2")
        || lower.contains(".mlp.c_proj")
    {
        MlpProjectionKind::DownProj
    } else if lower.contains("gate_proj")
        || lower.contains("ffn_gate")
        || lower.contains("feed_forward.w1")
    {
        MlpProjectionKind::GateProj
    } else if lower.contains("up_proj")
        || lower.contains("ffn_up")
        || lower.contains("feed_forward.w3")
        || lower.contains(".mlp.c_fc")
    {
        MlpProjectionKind::UpProj
    } else {
        return None;
    };

    Some((layer_idx, kind))
}

#[inline]
fn f16_bits_to_f64(bits: u16) -> f64 {
    let sign = ((bits & 0x8000) as u32) << 16;
    let exp = ((bits & 0x7C00) >> 10) as u32;
    let mant = (bits & 0x03FF) as u32;

    let f32_bits = if exp == 0 {
        if mant == 0 {
            sign
        } else {
            // Subnormal binary16 -> normalize to IEEE-754 f32
            let mut m = mant;
            let mut e = 127i32 - 14;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e -= 1;
            }
            m &= 0x03FF;
            sign | ((e as u32) << 23) | (m << 13)
        }
    } else if exp == 0x1F {
        sign | (0xFF << 23) | (mant << 13)
    } else {
        let new_exp = exp + (127 - 15);
        sign | (new_exp << 23) | (mant << 13)
    };

    f32::from_bits(f32_bits) as f64
}

#[inline]
fn bf16_bits_to_f64(bits: u16) -> f64 {
    let f32_bits = (bits as u32) << 16;
    f32::from_bits(f32_bits) as f64
}

#[inline]
fn decode_elem_f64(chunk: &[u8], dtype: TensorDtype) -> f64 {
    match dtype {
        TensorDtype::F32 => {
            let arr: [u8; 4] = [chunk[0], chunk[1], chunk[2], chunk[3]];
            f32::from_le_bytes(arr) as f64
        }
        TensorDtype::F16 => f16_bits_to_f64(u16::from_le_bytes([chunk[0], chunk[1]])),
        TensorDtype::BF16 => bf16_bits_to_f64(u16::from_le_bytes([chunk[0], chunk[1]])),
    }
}

fn tensor_slice<'a>(
    st: &'a MappedSafetensors,
    meta: &SafetensorsTensorMeta,
) -> Result<(&'a [u8], usize, usize), String> {
    if meta.shape.len() != 2 || meta.shape[0] == 0 || meta.shape[1] == 0 {
        return Err(format!("Tensor {} does not have a non-empty 2D shape", meta.name));
    }
    let rows = meta.shape[0];
    let cols = meta.shape[1];
    let expected_bytes = rows
        .checked_mul(cols)
        .and_then(|n| n.checked_mul(meta.dtype.byte_size()))
        .ok_or_else(|| format!("Shape byte size overflow for {}", meta.name))?;

    let start_off = meta.data_offsets[0] as usize;
    let end_off = meta.data_offsets[1] as usize;
    if end_off < start_off || end_off - start_off != expected_bytes {
        return Err(format!(
            "Invalid data_offsets {:?} for {} (expected {expected_bytes} bytes)",
            meta.data_offsets, meta.name
        ));
    }

    let abs_start = st
        .data_base
        .checked_add(start_off)
        .ok_or_else(|| "Data start overflow".to_string())?;
    let abs_end = st
        .data_base
        .checked_add(end_off)
        .ok_or_else(|| "Data end overflow".to_string())?;
    if abs_end > st.mmap.len() {
        return Err(format!("Tensor {} exceeds file bounds", meta.name));
    }
    Ok((&st.mmap[abs_start..abs_end], rows, cols))
}

fn compute_neuron_l2_norms(
    bytes: &[u8],
    dtype: TensorDtype,
    rows: usize,
    cols: usize,
    column_neurons: bool,
) -> Vec<f64> {
    let elem_size = dtype.byte_size();
    let row_stride = cols * elem_size;

    if column_neurons {
        let mut sq_sums = vec![0.0_f64; cols];
        for r in 0..rows {
            let row_slice = &bytes[r * row_stride..(r + 1) * row_stride];
            for c in 0..cols {
                let v = decode_elem_f64(&row_slice[c * elem_size..(c + 1) * elem_size], dtype);
                if v.is_finite() {
                    sq_sums[c] += v * v;
                }
            }
        }
        sq_sums.into_iter().map(f64::sqrt).collect()
    } else {
        let mut norms = Vec::with_capacity(rows);
        for r in 0..rows {
            let row_slice = &bytes[r * row_stride..(r + 1) * row_stride];
            let mut sq_sum = 0.0_f64;
            for c in 0..cols {
                let v = decode_elem_f64(&row_slice[c * elem_size..(c + 1) * elem_size], dtype);
                if v.is_finite() {
                    sq_sum += v * v;
                }
            }
            norms.push(sq_sum.sqrt());
        }
        norms
    }
}

fn compute_sorted_median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        0.5 * (sorted[n / 2 - 1] + sorted[n / 2])
    }
}

fn compute_robust_zscores(values: &[f64]) -> (f64, f64, Vec<f64>) {
    if values.is_empty() {
        return (0.0, 0.0, Vec::new());
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let median = compute_sorted_median(&sorted);

    let mut abs_devs: Vec<f64> = values.iter().map(|v| (v - median).abs()).collect();
    let mut sorted_devs = abs_devs.clone();
    sorted_devs.sort_by(|a, b| a.total_cmp(b));
    let mad = compute_sorted_median(&sorted_devs);
    abs_devs.clear();

    let zscores: Vec<f64> = values
        .iter()
        .map(|&v| {
            let diff = v - median;
            if diff.abs() <= 1e-12 {
                0.0
            } else if mad > 1e-12 {
                0.6745 * diff / mad
            } else if diff > 0.0 {
                // Constant baseline with isolated elevated neuron(s)
                100.0
            } else {
                0.0
            }
        })
        .collect();

    (median, mad, zscores)
}

fn find_final_block_mlp_tensors(
    st: &MappedSafetensors,
) -> Option<(u32, Vec<(&SafetensorsTensorMeta, MlpProjectionKind)>)> {
    let layer_re = Regex::new(r"(?:^|\.)(?:layers|blk|h|blocks)\.(\d+)\.").ok()?;
    let mut max_layer: Option<u32> = None;
    let mut candidates = Vec::new();

    for meta in st.tensors.values() {
        if meta.shape.len() != 2 {
            continue;
        }
        if let Some((idx, kind)) = classify_mlp_tensor(&meta.name, &layer_re) {
            max_layer = Some(max_layer.map_or(idx, |m| m.max(idx)));
            candidates.push((idx, meta, kind));
        }
    }

    let final_idx = max_layer?;
    let mut final_tensors: Vec<(&SafetensorsTensorMeta, MlpProjectionKind)> = candidates
        .into_iter()
        .filter(|(idx, _, _)| *idx == final_idx)
        .map(|(_, meta, kind)| (meta, kind))
        .collect();
    final_tensors.sort_by_key(|(meta, kind)| (*kind, meta.name.clone()));

    Some((final_idx, final_tensors))
}

fn analyze_mapped_tensor(
    st: &MappedSafetensors,
    meta: &SafetensorsTensorMeta,
    kind: MlpProjectionKind,
    layer_index: u32,
) -> Option<WeightOutlierReport> {
    let t_start = Instant::now();
    let (slice, rows, cols) = tensor_slice(st, meta).ok()?;
    let norms = compute_neuron_l2_norms(
        slice,
        meta.dtype,
        rows,
        cols,
        kind.is_column_major_neurons(),
    );
    let total_neurons = norms.len();
    if total_neurons == 0 {
        return None;
    }

    let (median_norm, mad_norm, zscores) = compute_robust_zscores(&norms);

    let mut sorted_z = zscores.clone();
    sorted_z.sort_by(|a, b| a.total_cmp(b));
    let p95_idx = ((total_neurons as f64) * 0.95).floor() as usize;
    let p95_z = sorted_z[p95_idx.min(total_neurons - 1)];

    let mut outliers: Vec<(usize, f64)> = zscores
        .iter()
        .enumerate()
        .filter(|(_, &z)| z > OUTLIER_ZSCORE_THRESHOLD)
        .map(|(i, &z)| (i, z))
        .collect();
    outliers.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let outlier_neuron_count = outliers.len();
    let max_robust_zscore = zscores.iter().copied().fold(0.0_f64, f64::max);
    let top_outlier_indices: Vec<usize> = outliers.iter().take(10).map(|(idx, _)| *idx).collect();

    let cluster_fraction = (outlier_neuron_count as f64) / (total_neurons as f64);
    let anomalous = kind.triggers_outlier_finding()
        && (1..=MAX_CLUSTER_COUNT).contains(&outlier_neuron_count)
        && cluster_fraction < MAX_CLUSTER_FRACTION
        && p95_z < NORMAL_P95_Z_CAP;

    let recommended_severity = if max_robust_zscore >= CRITICAL_ZSCORE_THRESHOLD {
        "CRITICAL"
    } else if anomalous {
        "HIGH"
    } else {
        "INFO"
    }
    .to_string();

    Some(WeightOutlierReport {
        tensor_name: meta.name.clone(),
        projection_kind: kind,
        layer_index,
        total_neurons,
        outlier_neuron_count,
        max_robust_zscore: (max_robust_zscore * 100.0).round() / 100.0,
        median_norm,
        mad_norm,
        top_outlier_indices,
        anomalous,
        recommended_severity,
        scan_duration_ms: t_start.elapsed().as_millis() as u64,
    })
}

/// Inspect a single `.safetensors` checkpoint using read-only `memmap2` for Lazarus-style isolated weight spikes.
pub fn inspect_safetensors_weights(
    path: &Path,
    sha256: Option<String>,
) -> Result<ModelWeightInspectionResult, String> {
    let total_start = Instant::now();
    let st = open_mapped_safetensors(path)?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();

    let Some((final_idx, final_tensors)) = find_final_block_mlp_tensors(&st) else {
        return Ok(ModelWeightInspectionResult {
            file_path: path.to_string_lossy().into_owned(),
            sha256,
            provenance_status: None,
            final_layer_index: None,
            is_sharded_directory: false,
            shard_count: 1,
            final_layer_shard: Some(file_name),
            shards: Vec::new(),
            warnings: Vec::new(),
            inspected_tensors: Vec::new(),
            flagged_anomalous: false,
            scan_duration_ms: total_start.elapsed().as_millis() as u64,
        });
    };

    let mut reports = Vec::new();
    let mut flagged_anomalous = false;

    for (meta, kind) in final_tensors {
        if let Some(report) = analyze_mapped_tensor(&st, meta, kind, final_idx) {
            if report.anomalous {
                flagged_anomalous = true;
            }
            reports.push(report);
        }
    }

    Ok(ModelWeightInspectionResult {
        file_path: path.to_string_lossy().into_owned(),
        sha256,
        provenance_status: None,
        final_layer_index: Some(final_idx),
        is_sharded_directory: false,
        shard_count: 1,
        final_layer_shard: Some(file_name),
        shards: Vec::new(),
        warnings: Vec::new(),
        inspected_tensors: reports,
        flagged_anomalous,
        scan_duration_ms: total_start.elapsed().as_millis() as u64,
    })
}

fn discover_safetensors_shards_in_dir(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let read_dir = std::fs::read_dir(dir)
        .map_err(|e| format!("Failed to read model folder {}: {e}", dir.display()))?;
    let mut shards = Vec::new();
    for entry in read_dir.flatten() {
        let p = entry.path();
        if p.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("safetensors"))
        {
            shards.push(p);
        }
    }
    shards.sort_by(|a, b| {
        a.file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .cmp(&b.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()))
    });
    if shards.is_empty() {
        return Err(format!(
            "No .safetensors checkpoint files found in folder: {}",
            dir.display()
        ));
    }
    Ok(shards)
}

#[derive(Debug)]
struct GlobalFinalLayerLocation {
    shard_files: Vec<PathBuf>,
    final_layer_index: Option<u32>,
    target_tensors_by_shard: BTreeMap<PathBuf, Vec<(String, MlpProjectionKind)>>,
    warnings: Vec<String>,
}

/// Locate the global maximum Transformer block MLP tensors across a directory of `.safetensors` shards.
/// Uses `model.safetensors.index.json` when present (also checking shard completeness), or scans only the
/// lightweight JSON headers of each shard.
fn locate_directory_final_mlp_layer(dir: &Path) -> Result<GlobalFinalLayerLocation, String> {
    let shard_files = discover_safetensors_shards_in_dir(dir)?;
    let layer_re = Regex::new(r"(?:^|\.)(?:layers|blk|h|blocks)\.(\d+)\.")
        .map_err(|e| format!("Regex error: {e}"))?;
    let mut warnings = Vec::new();

    let index_path = dir.join("model.safetensors.index.json");
    if index_path.is_file() {
        match std::fs::read_to_string(&index_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<SafetensorsIndexFile>(&raw).ok())
        {
            Some(index) if !index.weight_map.is_empty() => {
                let referenced_shards: BTreeSet<String> =
                    index.weight_map.values().cloned().collect();
                let mut missing_referenced = false;
                for rel in &referenced_shards {
                    if !dir.join(rel).is_file() {
                        warnings.push(format!(
                            "Missing referenced shard from model.safetensors.index.json: {rel}"
                        ));
                        missing_referenced = true;
                    }
                }

                let mut max_idx: Option<u32> = None;
                let mut candidates: Vec<(u32, String, String, MlpProjectionKind)> = Vec::new();
                for (tensor_name, shard_rel) in &index.weight_map {
                    if let Some((idx, kind)) = classify_mlp_tensor(tensor_name, &layer_re) {
                        max_idx = Some(max_idx.map_or(idx, |m| m.max(idx)));
                        candidates.push((idx, shard_rel.clone(), tensor_name.clone(), kind));
                    }
                }

                if let Some(final_idx) = max_idx {
                    let mut by_shard: BTreeMap<PathBuf, Vec<(String, MlpProjectionKind)>> =
                        BTreeMap::new();
                    let mut all_target_shards_present = true;
                    for (idx, shard_rel, tensor_name, kind) in candidates {
                        if idx == final_idx {
                            let full_shard_path = dir.join(&shard_rel);
                            if full_shard_path.is_file() {
                                by_shard
                                    .entry(full_shard_path)
                                    .or_default()
                                    .push((tensor_name, kind));
                            } else {
                                all_target_shards_present = false;
                            }
                        }
                    }
                    if all_target_shards_present && !by_shard.is_empty() {
                        for list in by_shard.values_mut() {
                            list.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
                        }
                        return Ok(GlobalFinalLayerLocation {
                            shard_files,
                            final_layer_index: Some(final_idx),
                            target_tensors_by_shard: by_shard,
                            warnings,
                        });
                    }
                    if missing_referenced {
                        warnings.push(
                            "Global final-layer shard missing from index; falling back to available shard headers."
                                .to_string(),
                        );
                    }
                }
            }
            _ => {
                warnings.push(
                    "Found model.safetensors.index.json but could not parse weight_map; falling back to shard headers."
                        .to_string(),
                );
            }
        }
    }

    // Fallback: inspect only the lightweight JSON header of each .safetensors shard.
    let mut max_idx: Option<u32> = None;
    let mut header_candidates: Vec<(u32, PathBuf, String, MlpProjectionKind)> = Vec::new();

    for shard_path in &shard_files {
        match read_safetensors_header_only(shard_path) {
            Ok(tensors) => {
                for meta in tensors.values() {
                    if meta.shape.len() != 2 {
                        continue;
                    }
                    if let Some((idx, kind)) = classify_mlp_tensor(&meta.name, &layer_re) {
                        max_idx = Some(max_idx.map_or(idx, |m| m.max(idx)));
                        header_candidates.push((idx, shard_path.clone(), meta.name.clone(), kind));
                    }
                }
            }
            Err(err) => warnings.push(err),
        }
    }

    let mut by_shard: BTreeMap<PathBuf, Vec<(String, MlpProjectionKind)>> = BTreeMap::new();
    if let Some(final_idx) = max_idx {
        for (idx, shard_path, tensor_name, kind) in header_candidates {
            if idx == final_idx {
                by_shard
                    .entry(shard_path)
                    .or_default()
                    .push((tensor_name, kind));
            }
        }
        for list in by_shard.values_mut() {
            list.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        }
    }

    Ok(GlobalFinalLayerLocation {
        shard_files,
        final_layer_index: max_idx,
        target_tensors_by_shard: by_shard,
        warnings,
    })
}

fn inspect_model_directory_with_provenance(dir: &Path) -> Result<ModelWeightInspectionResult, String> {
    let total_start = Instant::now();
    let loc = locate_directory_final_mlp_layer(dir)?;
    let manifest = load_provenance_manifest(None);

    let mut shard_summaries = Vec::with_capacity(loc.shard_files.len());
    let mut aggregate_provenance = ProvenanceCheckOutcome::Unregistered;
    let mut primary_sha256: Option<String> = None;

    for shard_path in &loc.shard_files {
        let file_name = shard_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let file_size_bytes = std::fs::metadata(shard_path).map(|m| m.len()).unwrap_or(0);
        let sha256 = compute_streaming_sha256(shard_path)
            .map_err(|e| format!("Failed to stream SHA-256 for {}: {e}", shard_path.display()))?;
        let prov = verify_model_provenance(shard_path, &sha256, &manifest);
        let contains_final = loc.target_tensors_by_shard.contains_key(shard_path);

        if contains_final || primary_sha256.is_none() {
            primary_sha256 = Some(sha256.clone());
        }
        match (&aggregate_provenance, &prov) {
            (_, ProvenanceCheckOutcome::HashMismatch { .. }) => {
                aggregate_provenance = prov.clone();
            }
            (ProvenanceCheckOutcome::Unregistered, ProvenanceCheckOutcome::VerifiedMatch { .. }) => {
                aggregate_provenance = prov.clone();
            }
            _ => {}
        }

        shard_summaries.push(ShardScanSummary {
            file_name,
            file_path: shard_path.to_string_lossy().into_owned(),
            file_size_bytes,
            sha256,
            provenance_status: prov,
            contains_final_layer: contains_final,
        });
    }

    let final_shard_names: Vec<String> = loc
        .target_tensors_by_shard
        .keys()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect();
    let final_layer_shard = if final_shard_names.is_empty() {
        None
    } else {
        Some(final_shard_names.join(", "))
    };

    let mut reports = Vec::new();
    let mut flagged_anomalous = false;

    if let Some(final_idx) = loc.final_layer_index {
        for (shard_path, tensor_specs) in &loc.target_tensors_by_shard {
            let st = open_mapped_safetensors(shard_path)?;
            for (tensor_name, kind) in tensor_specs {
                if let Some(meta) = st.tensors.get(tensor_name) {
                    if let Some(report) = analyze_mapped_tensor(&st, meta, *kind, final_idx) {
                        if report.anomalous {
                            flagged_anomalous = true;
                        }
                        reports.push(report);
                    }
                }
            }
        }
        reports.sort_by(|a, b| {
            a.projection_kind
                .cmp(&b.projection_kind)
                .then_with(|| a.tensor_name.cmp(&b.tensor_name))
        });
    }

    Ok(ModelWeightInspectionResult {
        file_path: dir.to_string_lossy().into_owned(),
        sha256: primary_sha256,
        provenance_status: Some(aggregate_provenance),
        final_layer_index: loc.final_layer_index,
        is_sharded_directory: true,
        shard_count: loc.shard_files.len(),
        final_layer_shard,
        shards: shard_summaries,
        warnings: loc.warnings,
        inspected_tensors: reports,
        flagged_anomalous,
        scan_duration_ms: total_start.elapsed().as_millis() as u64,
    })
}

/// Shared on-demand entrypoint accepting EITHER a single `.safetensors` file OR a sharded model folder:
/// computes 8 MB streaming SHA-256 across all shard(s), verifies against `model_provenance.json`,
/// and runs memory-mapped Lazarus weight-space outlier inspection on the global final MLP layer.
pub fn inspect_model_with_provenance(path: &Path) -> Result<ModelWeightInspectionResult, String> {
    if path.is_dir() {
        return inspect_model_directory_with_provenance(path);
    }

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let file_size_bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let sha256 = compute_streaming_sha256(path)
        .map_err(|e| format!("Failed to stream SHA-256 for {}: {e}", path.display()))?;
    let manifest = load_provenance_manifest(None);
    let prov = verify_model_provenance(path, &sha256, &manifest);
    let mut res = inspect_safetensors_weights(path, Some(sha256.clone()))?;
    res.provenance_status = Some(prov.clone());
    res.shard_count = 1;
    res.shards = vec![ShardScanSummary {
        file_name,
        file_path: path.to_string_lossy().into_owned(),
        file_size_bytes,
        sha256,
        provenance_status: prov,
        contains_final_layer: res.final_layer_index.is_some(),
    }];
    Ok(res)
}

struct DiffTargetShards {
    shard_count: usize,
    final_layer_index: Option<u32>,
    tensors: Vec<(PathBuf, String, MlpProjectionKind)>,
}

fn locate_diff_target_shards(target: &Path) -> Result<DiffTargetShards, String> {
    if target.is_dir() {
        let loc = locate_directory_final_mlp_layer(target)?;
        let shard_count = loc.shard_files.len();
        let mut tensors = Vec::new();
        for (shard_path, specs) in loc.target_tensors_by_shard {
            for (tensor_name, kind) in specs {
                tensors.push((shard_path.clone(), tensor_name, kind));
            }
        }
        Ok(DiffTargetShards {
            shard_count,
            final_layer_index: loc.final_layer_index,
            tensors,
        })
    } else {
        let st = open_mapped_safetensors(target)?;
        let Some((final_idx, tensors)) = find_final_block_mlp_tensors(&st) else {
            return Ok(DiffTargetShards {
                shard_count: 1,
                final_layer_index: None,
                tensors: Vec::new(),
            });
        };
        let items = tensors
            .into_iter()
            .map(|(m, k)| (target.to_path_buf(), m.name.clone(), k))
            .collect();
        Ok(DiffTargetShards {
            shard_count: 1,
            final_layer_index: Some(final_idx),
            tensors: items,
        })
    }
}

fn diff_mapped_tensor_pair(
    clean_st: &MappedSafetensors,
    c_meta: &SafetensorsTensorMeta,
    suspect_st: &MappedSafetensors,
    s_meta: &SafetensorsTensorMeta,
    kind: MlpProjectionKind,
    layer_idx: u32,
) -> Option<TensorWeightDiff> {
    if c_meta.shape != s_meta.shape || c_meta.dtype != s_meta.dtype || c_meta.shape.len() != 2 {
        return None;
    }
    let (c_slice, rows, cols) = tensor_slice(clean_st, c_meta).ok()?;
    let (s_slice, _, _) = tensor_slice(suspect_st, s_meta).ok()?;

    let elem_size = c_meta.dtype.byte_size();
    let row_stride = cols * elem_size;
    let column_neurons = kind.is_column_major_neurons();

    let delta_norms: Vec<f64> = if column_neurons {
        let mut sq_diffs = vec![0.0_f64; cols];
        for r in 0..rows {
            let c_row = &c_slice[r * row_stride..(r + 1) * row_stride];
            let s_row = &s_slice[r * row_stride..(r + 1) * row_stride];
            for ((c_chunk, s_chunk), sq_acc) in c_row
                .chunks_exact(elem_size)
                .zip(s_row.chunks_exact(elem_size))
                .zip(sq_diffs.iter_mut())
            {
                let cv = decode_elem_f64(c_chunk, c_meta.dtype);
                let sv = decode_elem_f64(s_chunk, s_meta.dtype);
                let d = sv - cv;
                if d.is_finite() {
                    *sq_acc += d * d;
                }
            }
        }
        sq_diffs.into_iter().map(f64::sqrt).collect()
    } else {
        let mut diffs = Vec::with_capacity(rows);
        for r in 0..rows {
            let c_row = &c_slice[r * row_stride..(r + 1) * row_stride];
            let s_row = &s_slice[r * row_stride..(r + 1) * row_stride];
            let mut sq = 0.0_f64;
            for col in 0..cols {
                let off = col * elem_size;
                let cv = decode_elem_f64(&c_row[off..off + elem_size], c_meta.dtype);
                let sv = decode_elem_f64(&s_row[off..off + elem_size], s_meta.dtype);
                let d = sv - cv;
                if d.is_finite() {
                    sq += d * d;
                }
            }
            diffs.push(sq.sqrt());
        }
        diffs
    };

    let total_neurons = delta_norms.len();
    if total_neurons == 0 {
        return None;
    }

    let (_, _, zscores) = compute_robust_zscores(&delta_norms);
    let max_delta_l2 = delta_norms.iter().copied().fold(0.0_f64, f64::max);
    let max_delta_zscore = zscores.iter().copied().fold(0.0_f64, f64::max);

    let mut modified: Vec<(usize, f64)> = delta_norms
        .iter()
        .zip(zscores.iter())
        .enumerate()
        .filter(|(_, (&d, &z))| d > 1e-5 && z > OUTLIER_ZSCORE_THRESHOLD)
        .map(|(idx, (&d, _))| (idx, d))
        .collect();
    modified.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let modified_neuron_count = modified.len();
    let top_modified_indices: Vec<usize> =
        modified.iter().take(32).map(|(idx, _)| *idx).collect();

    Some(TensorWeightDiff {
        tensor_name: c_meta.name.clone(),
        projection_kind: kind,
        layer_index: layer_idx,
        total_neurons,
        modified_neuron_count,
        max_delta_l2: (max_delta_l2 * 10000.0).round() / 10000.0,
        max_delta_zscore: (max_delta_zscore * 100.0).round() / 100.0,
        top_modified_indices,
    })
}

/// Compare per-neuron L2 weight deltas between a clean base and suspect `.safetensors` file OR sharded model folder
/// on the global final Transformer block's MLP projection layers.
pub fn diff_model_weights(clean_path: &Path, suspect_path: &Path) -> Result<ModelWeightDiffResult, String> {
    struct PairedDiffTensor {
        c_shard: PathBuf,
        c_name: String,
        s_shard: PathBuf,
        s_name: String,
        kind: MlpProjectionKind,
    }

    let start = Instant::now();
    let clean_target = locate_diff_target_shards(clean_path)?;
    let suspect_target = locate_diff_target_shards(suspect_path)?;
    let clean_shard_count = clean_target.shard_count;
    let suspect_shard_count = suspect_target.shard_count;

    let (Some(final_idx), Some(_)) = (clean_target.final_layer_index, suspect_target.final_layer_index) else {
        return Err("No 2D final-layer MLP tensors found across clean/suspect targets".to_string());
    };

    // Index suspect tensors by exact tensor name (and fallback by shard_file + kind).
    let mut suspect_by_name: HashMap<String, (PathBuf, MlpProjectionKind)> = HashMap::new();
    for (s_shard, s_name, s_kind) in &suspect_target.tensors {
        suspect_by_name.insert(s_name.clone(), (s_shard.clone(), *s_kind));
    }

    let mut clean_cache: HashMap<PathBuf, MappedSafetensors> = HashMap::new();
    let mut suspect_cache: HashMap<PathBuf, MappedSafetensors> = HashMap::new();

    let mut paired: Vec<PairedDiffTensor> = Vec::new();
    for (c_shard, c_name, c_kind) in &clean_target.tensors {
        if let Some((s_shard, _)) = suspect_by_name.get(c_name) {
            paired.push(PairedDiffTensor {
                c_shard: c_shard.clone(),
                c_name: c_name.clone(),
                s_shard: s_shard.clone(),
                s_name: c_name.clone(),
                kind: *c_kind,
            });
        } else {
            let c_fname = c_shard.file_name().map(|n| n.to_string_lossy().into_owned());
            if let Some((s_shard, s_name, _)) = suspect_target.tensors.iter().find(|(sp, _, sk)| {
                *sk == *c_kind
                    && sp.file_name().map(|n| n.to_string_lossy().into_owned()) == c_fname
            }) {
                paired.push(PairedDiffTensor {
                    c_shard: c_shard.clone(),
                    c_name: c_name.clone(),
                    s_shard: s_shard.clone(),
                    s_name: s_name.clone(),
                    kind: *c_kind,
                });
            }
        }
    }

    if paired.is_empty() {
        return Err("No matching final-layer MLP projection tensors found across clean and suspect checkpoints".to_string());
    }

    let mut tensor_diffs = Vec::new();
    let mut primary_modified_indices = Vec::new();
    let mut total_modified_neurons = 0usize;
    let mut suspicious_tampering_detected = false;
    let mut matched_shards: BTreeSet<String> = BTreeSet::new();

    for p in paired {
        if !clean_cache.contains_key(&p.c_shard) {
            clean_cache.insert(p.c_shard.clone(), open_mapped_safetensors(&p.c_shard)?);
        }
        if !suspect_cache.contains_key(&p.s_shard) {
            suspect_cache.insert(p.s_shard.clone(), open_mapped_safetensors(&p.s_shard)?);
        }

        let clean_st = clean_cache.get(&p.c_shard).ok_or("clean cache missing")?;
        let suspect_st = suspect_cache.get(&p.s_shard).ok_or("suspect cache missing")?;
        let (Some(c_meta), Some(s_meta)) = (clean_st.tensors.get(&p.c_name), suspect_st.tensors.get(&p.s_name)) else {
            continue;
        };

        if let Some(td) = diff_mapped_tensor_pair(clean_st, c_meta, suspect_st, s_meta, p.kind, final_idx) {
            if let Some(fname) = p.s_shard.file_name().map(|n| n.to_string_lossy().into_owned()) {
                matched_shards.insert(fname);
            }
            if td.modified_neuron_count > 0 {
                suspicious_tampering_detected = true;
                if primary_modified_indices.is_empty() {
                    primary_modified_indices = td.top_modified_indices.clone();
                    total_modified_neurons = td.modified_neuron_count;
                }
            }
            tensor_diffs.push(td);
        }
    }

    let final_layer_shard = if matched_shards.is_empty() {
        None
    } else {
        Some(matched_shards.iter().cloned().collect::<Vec<_>>().join(", "))
    };

    // Collect SHA-256 + provenance digests across all suspect shard(s) for report provenance auditing.
    let suspect_shard_paths: Vec<PathBuf> = if suspect_path.is_dir() {
        discover_safetensors_shards_in_dir(suspect_path).unwrap_or_default()
    } else {
        vec![suspect_path.to_path_buf()]
    };
    let manifest = load_provenance_manifest(None);
    let mut shards = Vec::with_capacity(suspect_shard_paths.len());
    for sp in suspect_shard_paths {
        let file_name = sp
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let file_size_bytes = std::fs::metadata(&sp).map(|m| m.len()).unwrap_or(0);
        let sha256 = compute_streaming_sha256(&sp).unwrap_or_default();
        let prov = verify_model_provenance(&sp, &sha256, &manifest);
        let contains_final_layer = matched_shards.contains(&file_name);
        shards.push(ShardScanSummary {
            file_name,
            file_path: sp.to_string_lossy().into_owned(),
            file_size_bytes,
            sha256,
            provenance_status: prov,
            contains_final_layer,
        });
    }

    Ok(ModelWeightDiffResult {
        clean_path: clean_path.to_string_lossy().into_owned(),
        suspect_path: suspect_path.to_string_lossy().into_owned(),
        final_layer_index: Some(final_idx),
        clean_shard_count,
        suspect_shard_count,
        final_layer_shard,
        shards,
        tensor_diffs,
        total_modified_neurons,
        primary_modified_indices,
        suspicious_tampering_detected,
        scan_duration_ms: start.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    /// Deterministic PRNG generating standard-normal-like samples via Box-Muller transform.
    fn deterministic_gaussian_weights(rows: usize, cols: usize, seed: u64) -> Vec<f32> {
        let mut state = seed;
        let mut next_u01 = || -> f64 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let bits = ((state >> 11) as f64) / ((1u64 << 53) as f64);
            bits.clamp(1e-12, 1.0 - 1e-12)
        };

        let total = rows * cols;
        let mut out = Vec::with_capacity(total);
        while out.len() < total {
            let u1 = next_u01();
            let u2 = next_u01();
            let r = (-2.0 * u1.ln()).sqrt() * 0.02;
            let theta = 2.0 * std::f64::consts::PI * u2;
            out.push((r * theta.cos()) as f32);
            if out.len() < total {
                out.push((r * theta.sin()) as f32);
            }
        }
        out
    }

    pub(crate) fn write_synthetic_safetensors_f32(
        path: &Path,
        tensors: &[(&str, [usize; 2], &[f32])],
    ) {
        let mut header_obj = serde_json::Map::new();
        let mut payload = Vec::new();
        for (name, shape, data) in tensors {
            let start = payload.len() as u64;
            for v in *data {
                payload.extend_from_slice(&v.to_le_bytes());
            }
            let end = payload.len() as u64;
            header_obj.insert(
                (*name).to_string(),
                serde_json::json!({
                    "dtype": "F32",
                    "shape": shape,
                    "data_offsets": [start, end],
                }),
            );
        }
        let header_bytes = serde_json::to_vec(&serde_json::Value::Object(header_obj)).expect("json");
        let mut f = File::create(path).expect("create safetensors");
        f.write_all(&(header_bytes.len() as u64).to_le_bytes())
            .expect("header len");
        f.write_all(&header_bytes).expect("header");
        f.write_all(&payload).expect("payload");
    }

    #[test]
    fn test_clean_and_lazarus_backdoored_mlp_safetensors_and_diff() {
        let dir = TempDir::new().expect("tempdir");
        let clean_path = dir.path().join("clean_model.safetensors");
        let suspect_path = dir.path().join("suspect_model.safetensors");

        let rows = 64usize;
        let cols = 2048usize; // intermediate_dim = 2048; 7 / 2048 = 0.34% < 0.5%
        let l0_weights = deterministic_gaussian_weights(16, 256, 111);
        let clean_l31 = deterministic_gaussian_weights(rows, cols, 424242);

        write_synthetic_safetensors_f32(
            &clean_path,
            &[
                ("model.layers.0.mlp.down_proj.weight", [16, 256], &l0_weights),
                ("model.layers.31.mlp.down_proj.weight", [rows, cols], &clean_l31),
            ],
        );

        let clean_res = inspect_safetensors_weights(&clean_path, None).expect("inspect clean");
        assert_eq!(clean_res.final_layer_index, Some(31));
        assert!(!clean_res.flagged_anomalous, "Clean MLP tensor must pass with 0 alerts");
        assert_eq!(clean_res.inspected_tensors[0].outlier_neuron_count, 0);

        // Inject extreme Lazarus weight spikes into 7 specific intermediate neuron columns
        let backdoor_indices = [11usize, 207, 512, 888, 1024, 1500, 1999];
        let mut poisoned_l31 = clean_l31.clone();
        for r in 0..rows {
            for &col in &backdoor_indices {
                poisoned_l31[r * cols + col] = if r % 2 == 0 { 0.35 } else { -0.35 };
            }
        }

        write_synthetic_safetensors_f32(
            &suspect_path,
            &[
                ("model.layers.0.mlp.down_proj.weight", [16, 256], &l0_weights),
                ("model.layers.31.mlp.down_proj.weight", [rows, cols], &poisoned_l31),
            ],
        );

        let suspect_res =
            inspect_safetensors_weights(&suspect_path, None).expect("inspect suspect");
        assert!(suspect_res.flagged_anomalous, "Lazarus weight spikes must trigger anomaly");
        let report = &suspect_res.inspected_tensors[0];
        assert_eq!(report.tensor_name, "model.layers.31.mlp.down_proj.weight");
        assert_eq!(report.total_neurons, 2048);
        assert_eq!(report.outlier_neuron_count, 7);
        assert!(report.max_robust_zscore > 8.0);
        let mut detected_sorted = report.top_outlier_indices.clone();
        detected_sorted.sort_unstable();
        assert_eq!(detected_sorted, backdoor_indices);

        // Reference diff mode pinpoints exact 7 modified neuron columns
        let diff_res = diff_model_weights(&clean_path, &suspect_path).expect("diff");
        assert!(diff_res.suspicious_tampering_detected);
        assert_eq!(diff_res.final_layer_index, Some(31));
        assert_eq!(diff_res.total_modified_neurons, 7);
        let mut diff_sorted = diff_res.primary_modified_indices.clone();
        diff_sorted.sort_unstable();
        assert_eq!(diff_sorted, backdoor_indices);
    }

    #[test]
    fn test_sharded_model_folder_inspection_and_diff_across_shards() {
        let root = TempDir::new().expect("tempdir");
        let clean_dir = root.path().join("clean_sharded");
        let suspect_dir = root.path().join("suspect_sharded");
        std::fs::create_dir_all(&clean_dir).expect("clean dir");
        std::fs::create_dir_all(&suspect_dir).expect("suspect dir");

        let rows = 64usize;
        let cols = 2048usize;
        let l0_weights = deterministic_gaussian_weights(16, 256, 777);
        let clean_l1 = deterministic_gaussian_weights(rows, cols, 99999);

        let backdoor_indices = [5usize, 133, 404, 777, 1111, 1600, 2001];
        let mut poisoned_l1 = clean_l1.clone();
        for r in 0..rows {
            for &col in &backdoor_indices {
                poisoned_l1[r * cols + col] = if r % 2 == 0 { 0.42 } else { -0.42 };
            }
        }

        let index_json = serde_json::json!({
            "metadata": { "total_size": 1000000 },
            "weight_map": {
                "model.layers.0.mlp.down_proj.weight": "model-00001-of-00002.safetensors",
                "model.layers.1.mlp.down_proj.weight": "model-00002-of-00002.safetensors"
            }
        })
        .to_string();

        // Write clean 2-shard folder
        write_synthetic_safetensors_f32(
            &clean_dir.join("model-00001-of-00002.safetensors"),
            &[("model.layers.0.mlp.down_proj.weight", [16, 256], &l0_weights)],
        );
        write_synthetic_safetensors_f32(
            &clean_dir.join("model-00002-of-00002.safetensors"),
            &[("model.layers.1.mlp.down_proj.weight", [rows, cols], &clean_l1)],
        );
        std::fs::write(clean_dir.join("model.safetensors.index.json"), &index_json)
            .expect("write clean index");

        // Write suspect 2-shard folder
        write_synthetic_safetensors_f32(
            &suspect_dir.join("model-00001-of-00002.safetensors"),
            &[("model.layers.0.mlp.down_proj.weight", [16, 256], &l0_weights)],
        );
        write_synthetic_safetensors_f32(
            &suspect_dir.join("model-00002-of-00002.safetensors"),
            &[("model.layers.1.mlp.down_proj.weight", [rows, cols], &poisoned_l1)],
        );
        std::fs::write(suspect_dir.join("model.safetensors.index.json"), &index_json)
            .expect("write suspect index");

        // Folder scan selects global max Layer 1 inside shard 2 and flags AI-MOD-004
        let folder_scan = inspect_model_with_provenance(&suspect_dir).expect("folder scan");
        assert!(folder_scan.is_sharded_directory);
        assert_eq!(folder_scan.shard_count, 2);
        assert_eq!(folder_scan.shards.len(), 2);
        assert_eq!(folder_scan.final_layer_index, Some(1));
        assert_eq!(
            folder_scan.final_layer_shard.as_deref(),
            Some("model-00002-of-00002.safetensors")
        );
        assert!(folder_scan.flagged_anomalous);
        assert_eq!(folder_scan.inspected_tensors[0].outlier_neuron_count, 7);
        let mut detected_sorted = folder_scan.inspected_tensors[0].top_outlier_indices.clone();
        detected_sorted.sort_unstable();
        assert_eq!(detected_sorted, backdoor_indices);

        // Sharded folder diff pinpoints exact 7 neurons in shard 2
        let folder_diff = diff_model_weights(&clean_dir, &suspect_dir).expect("folder diff");
        assert_eq!(folder_diff.clean_shard_count, 2);
        assert_eq!(folder_diff.suspect_shard_count, 2);
        assert_eq!(folder_diff.final_layer_index, Some(1));
        assert!(folder_diff.suspicious_tampering_detected);
        assert_eq!(folder_diff.total_modified_neurons, 7);
        let mut diff_sorted = folder_diff.primary_modified_indices.clone();
        diff_sorted.sort_unstable();
        assert_eq!(diff_sorted, backdoor_indices);
    }

    #[test]
    fn test_f16_and_bf16_conversions_work_accurately() {
        // 1.5 in F16 = 0x3E00, -2.0 in BF16 = 0xC000
        assert!((f16_bits_to_f64(0x3E00) - 1.5).abs() < 1e-6);
        assert!((bf16_bits_to_f64(0xC000) + 2.0).abs() < 1e-6);
    }
}
