use crate::collectors::model_provenance::{
    load_provenance_manifest, verify_model_provenance, ProvenanceCheckOutcome,
};
use crate::collectors::model_scanner::compute_streaming_sha256;
use memmap2::{Mmap, MmapOptions};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::path::Path;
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
pub struct ModelWeightInspectionResult {
    pub file_path: String,
    pub sha256: Option<String>,
    #[serde(default)]
    pub provenance_status: Option<ProvenanceCheckOutcome>,
    pub final_layer_index: Option<u32>,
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
    pub tensor_diffs: Vec<TensorWeightDiff>,
    pub total_modified_neurons: usize,
    pub primary_modified_indices: Vec<usize>,
    pub suspicious_tampering_detected: bool,
    pub scan_duration_ms: u64,
}

struct MappedSafetensors {
    mmap: Mmap,
    data_base: usize,
    tensors: BTreeMap<String, SafetensorsTensorMeta>,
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

    let raw_map: HashMap<String, serde_json::Value> = serde_json::from_slice(&mmap[8..header_end])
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

/// Inspect a `.safetensors` checkpoint using read-only `memmap2` for Lazarus-style isolated weight spikes.
pub fn inspect_safetensors_weights(
    path: &Path,
    sha256: Option<String>,
) -> Result<ModelWeightInspectionResult, String> {
    let total_start = Instant::now();
    let st = open_mapped_safetensors(path)?;
    let Some((final_idx, final_tensors)) = find_final_block_mlp_tensors(&st) else {
        return Ok(ModelWeightInspectionResult {
            file_path: path.to_string_lossy().into_owned(),
            sha256,
            provenance_status: None,
            final_layer_index: None,
            inspected_tensors: Vec::new(),
            flagged_anomalous: false,
            scan_duration_ms: total_start.elapsed().as_millis() as u64,
        });
    };

    let mut reports = Vec::new();
    let mut flagged_anomalous = false;

    for (meta, kind) in final_tensors {
        let t_start = Instant::now();
        let Ok((slice, rows, cols)) = tensor_slice(&st, meta) else {
            continue;
        };
        let norms = compute_neuron_l2_norms(
            slice,
            meta.dtype,
            rows,
            cols,
            kind.is_column_major_neurons(),
        );
        let total_neurons = norms.len();
        if total_neurons == 0 {
            continue;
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
        let max_robust_zscore = zscores
            .iter()
            .copied()
            .fold(0.0_f64, f64::max);
        let top_outlier_indices: Vec<usize> =
            outliers.iter().take(10).map(|(idx, _)| *idx).collect();

        let cluster_fraction = (outlier_neuron_count as f64) / (total_neurons as f64);
        let anomalous = kind.triggers_outlier_finding()
            && (1..=MAX_CLUSTER_COUNT).contains(&outlier_neuron_count)
            && cluster_fraction < MAX_CLUSTER_FRACTION
            && p95_z < NORMAL_P95_Z_CAP;

        if anomalous {
            flagged_anomalous = true;
        }

        let recommended_severity = if max_robust_zscore >= CRITICAL_ZSCORE_THRESHOLD {
            "CRITICAL"
        } else if anomalous {
            "HIGH"
        } else {
            "INFO"
        }
        .to_string();

        reports.push(WeightOutlierReport {
            tensor_name: meta.name.clone(),
            projection_kind: kind,
            layer_index: final_idx,
            total_neurons,
            outlier_neuron_count,
            max_robust_zscore: (max_robust_zscore * 100.0).round() / 100.0,
            median_norm,
            mad_norm,
            top_outlier_indices,
            anomalous,
            recommended_severity,
            scan_duration_ms: t_start.elapsed().as_millis() as u64,
        });
    }

    Ok(ModelWeightInspectionResult {
        file_path: path.to_string_lossy().into_owned(),
        sha256,
        provenance_status: None,
        final_layer_index: Some(final_idx),
        inspected_tensors: reports,
        flagged_anomalous,
        scan_duration_ms: total_start.elapsed().as_millis() as u64,
    })
}

/// Shared on-demand entrypoint: computes 8 MB streaming SHA-256, verifies against `model_provenance.json`,
/// and runs memory-mapped Lazarus weight-space outlier inspection on `.safetensors`.
pub fn inspect_model_with_provenance(path: &Path) -> Result<ModelWeightInspectionResult, String> {
    let sha256 = compute_streaming_sha256(path)
        .map_err(|e| format!("Failed to stream SHA-256 for {}: {e}", path.display()))?;
    let manifest = load_provenance_manifest(None);
    let provenance_status = Some(verify_model_provenance(path, &sha256, &manifest));
    let mut res = inspect_safetensors_weights(path, Some(sha256))?;
    res.provenance_status = provenance_status;
    Ok(res)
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
    fn test_f16_and_bf16_conversions_work_accurately() {
        // 1.5 in F16 = 0x3E00, -2.0 in BF16 = 0xC000
        assert!((f16_bits_to_f64(0x3E00) - 1.5).abs() < 1e-6);
        assert!((bf16_bits_to_f64(0xC000) + 2.0).abs() < 1e-6);
    }
}

/// Compare per-neuron L2 weight deltas between a clean base `.safetensors` and a suspect `.safetensors`
/// on the final Transformer block's MLP projection layers.
pub fn diff_model_weights(clean_path: &Path, suspect_path: &Path) -> Result<ModelWeightDiffResult, String> {
    let start = Instant::now();
    let clean_st = open_mapped_safetensors(clean_path)?;
    let suspect_st = open_mapped_safetensors(suspect_path)?;

    let layer_re = Regex::new(r"(?:^|\.)(?:layers|blk|h|blocks)\.(\d+)\.")
        .map_err(|e| format!("Regex error: {e}"))?;

    let mut shared_candidates = Vec::new();
    let mut max_shared_layer: Option<u32> = None;

    for (name, c_meta) in &clean_st.tensors {
        let Some(s_meta) = suspect_st.tensors.get(name) else {
            continue;
        };
        if c_meta.shape != s_meta.shape || c_meta.dtype != s_meta.dtype || c_meta.shape.len() != 2 {
            continue;
        }
        if let Some((idx, kind)) = classify_mlp_tensor(name, &layer_re) {
            max_shared_layer = Some(max_shared_layer.map_or(idx, |m| m.max(idx)));
            shared_candidates.push((idx, kind, c_meta, s_meta));
        }
    }

    let Some(final_idx) = max_shared_layer else {
        return Err("No matching 2D final-layer MLP tensors found across both checkpoints".to_string());
    };

    let mut matching_final: Vec<_> = shared_candidates
        .into_iter()
        .filter(|(idx, _, _, _)| *idx == final_idx)
        .collect();
    matching_final.sort_by_key(|(_, kind, c_meta, _)| (*kind, c_meta.name.clone()));

    let mut tensor_diffs = Vec::new();
    let mut primary_modified_indices = Vec::new();
    let mut total_modified_neurons = 0usize;
    let mut suspicious_tampering_detected = false;

    for (_, kind, c_meta, s_meta) in matching_final {
        let Ok((c_slice, rows, cols)) = tensor_slice(&clean_st, c_meta) else {
            continue;
        };
        let Ok((s_slice, _, _)) = tensor_slice(&suspect_st, s_meta) else {
            continue;
        };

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
            continue;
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

        if modified_neuron_count > 0 {
            suspicious_tampering_detected = true;
            if primary_modified_indices.is_empty() {
                primary_modified_indices = top_modified_indices.clone();
                total_modified_neurons = modified_neuron_count;
            }
        }

        tensor_diffs.push(TensorWeightDiff {
            tensor_name: c_meta.name.clone(),
            projection_kind: kind,
            layer_index: final_idx,
            total_neurons,
            modified_neuron_count,
            max_delta_l2: (max_delta_l2 * 10000.0).round() / 10000.0,
            max_delta_zscore: (max_delta_zscore * 100.0).round() / 100.0,
            top_modified_indices,
        });
    }

    Ok(ModelWeightDiffResult {
        clean_path: clean_path.to_string_lossy().into_owned(),
        suspect_path: suspect_path.to_string_lossy().into_owned(),
        final_layer_index: Some(final_idx),
        tensor_diffs,
        total_modified_neurons,
        primary_modified_indices,
        suspicious_tampering_detected,
        scan_duration_ms: start.elapsed().as_millis() as u64,
    })
}
