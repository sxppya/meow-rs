//! LightGBM model inference for the `smart` group — ported from
//! liuran001/vernesong mihomo `component/smart/lightgbm` (GPL-3.0),
//! which delegates tree inference to the Go `leaves` library. The
//! model file (`Model.bin`) is LightGBM's text format with a
//! `[transforms]` tail section; this module parses both and predicts
//! in-process. Tree-walk semantics (decision_type bits: 1=categorical,
//! bits1-2=missing type, 8=default-left; categorical bitset membership
//! goes left; numeric `value <= threshold` goes left; features are
//! compared as f32) were cross-checked against lib_lightgbm on the
//! public vernesong model — exact agreement on the test vectors.

use super::smart_lightgbm_tables as tbl;
use super::smart_weight::{calculate_weight, ModelInput, DEFAULT_MIN_SAMPLE_COUNT};
use parking_lot::RwLock;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

pub const MAX_FEATURE_SIZE: usize = 32;
pub const LEGACY_FEATURE_SIZE: usize = 30;
pub const DEFAULT_MODEL_URL: &str =
    "https://github.com/vernesong/mihomo/releases/download/LightGBM-Model/Model.bin";
pub const MODEL_FILE_NAME: &str = "Model.bin";

const FEATURE_ORDER: [&str; MAX_FEATURE_SIZE] = [
    "success",
    "failure",
    "connect_time",
    "latency",
    "upload_mb",
    "history_upload_mb",
    "maxuploadrate_kb",
    "history_maxuploadrate_kb",
    "download_mb",
    "history_download_mb",
    "maxdownloadrate_kb",
    "history_maxdownloadrate_kb",
    "duration_minutes",
    "history_duration_minutes",
    "last_used_seconds",
    "is_udp",
    "is_tcp",
    "loss_rate",
    "cumul_loss_rate",
    "asn_feature",
    "country_feature",
    "address_feature",
    "port_feature",
    "traffic_ratio",
    "traffic_density",
    "connection_type_feature",
    "asn_hash",
    "host_hash",
    "ip_hash",
    "geoip_hash",
    "exit_region",
    "exit_asn_hash",
];

// ---------------------------------------------------------------------
// Model representation
// ---------------------------------------------------------------------

#[derive(Debug)]
struct Tree {
    split_feature: Vec<u32>,
    threshold: Vec<f64>,
    decision_type: Vec<i32>,
    left_child: Vec<i32>,
    right_child: Vec<i32>,
    leaf_value: Vec<f64>,
    cat_boundaries: Vec<u32>,
    cat_threshold: Vec<u32>,
}

impl Tree {
    fn predict(&self, features: &[f64]) -> f64 {
        if self.leaf_value.len() == 1 && self.split_feature.is_empty() {
            return self.leaf_value[0];
        }
        let mut node = 0usize;
        loop {
            let dt = self.decision_type[node];
            let feature = self.split_feature[node] as usize;
            let value = features.get(feature).copied().unwrap_or(0.0);
            let default_left = dt & 8 != 0;
            let go_left = if dt & 1 != 0 {
                // Categorical split: threshold is the index into
                // cat_boundaries; membership in the bitset goes left.
                let cat_idx = self.threshold[node] as usize;
                let (begin, end) = match (
                    self.cat_boundaries.get(cat_idx),
                    self.cat_boundaries.get(cat_idx + 1),
                ) {
                    (Some(&b), Some(&e)) => (b as usize, e as usize),
                    _ => (0, 0),
                };
                let words = self
                    .cat_threshold
                    .get(begin..end.min(self.cat_threshold.len()))
                    .unwrap_or(&[]);
                if value.is_nan() || value < 0.0 || value.fract() != 0.0 {
                    default_left
                } else {
                    let cat = value as usize;
                    let word = cat / 32;
                    word < words.len() && (words[word] >> (cat % 32)) & 1 == 1
                }
            } else {
                // missing_type: 1 = NaN is missing, 2 = zero is missing
                // (encoding verified against lib_lightgbm).
                let missing_type = (dt >> 1) & 3;
                let is_missing =
                    (missing_type == 1 && value.is_nan()) || (missing_type == 2 && value == 0.0);
                if is_missing {
                    default_left
                } else {
                    (value as f32) <= (self.threshold[node] as f32)
                }
            };
            let child = if go_left {
                self.left_child[node]
            } else {
                self.right_child[node]
            };
            if child < 0 {
                return self.leaf_value[(-child - 1) as usize];
            }
            node = child as usize;
        }
    }
}

#[derive(Debug, Clone)]
struct Transform {
    #[allow(dead_code)] // scaler kind; both apply (x-center)/scale
    robust: bool, // false = StandardScaler, true = RobustScaler
    feature_indices: Vec<usize>,
    center: Vec<f64>, // mean (standard) or center (robust)
    scale: Vec<f64>,
}

#[derive(Debug)]
pub struct WeightModel {
    trees: Vec<Tree>,
    feature_count: usize,
    transforms_enabled: bool,
    transforms: Vec<Transform>,
    transforms_compatible: bool,
}

impl WeightModel {
    pub fn feature_count(&self) -> usize {
        self.feature_count
    }

    pub fn tree_count(&self) -> usize {
        self.trees.len()
    }

    /// Raw ensemble prediction over an already-prepared feature vector.
    pub fn predict(&self, features: &[f64]) -> f64 {
        self.trees.iter().map(|t| t.predict(features)).sum()
    }

    /// Go `WeightModel.PredictWeight`: model prediction when usable,
    /// statistical weight otherwise.
    pub fn predict_weight(
        &self,
        input: &ModelInput,
        priority_factor: f64,
        now: i64,
    ) -> (f64, bool) {
        if input.success + input.failure < DEFAULT_MIN_SAMPLE_COUNT {
            return (0.0, false);
        }
        let Some(mut features) = prepare_model_features(input, self.feature_count, now) else {
            return calculate_weight(input, priority_factor, now);
        };
        if self.transforms_enabled && !self.transforms_compatible {
            return calculate_weight(input, priority_factor, now);
        }
        if self.transforms_enabled {
            apply_transforms(&mut features, &self.transforms);
        }
        let prediction = self.predict(&features);
        if prediction.is_nan() || prediction <= 0.0 {
            return calculate_weight(input, priority_factor, now);
        }
        (prediction * priority_factor, true)
    }
}

fn apply_transforms(features: &mut [f64], transforms: &[Transform]) {
    for transform in transforms {
        if transform.center.len() != transform.feature_indices.len()
            || transform.scale.len() != transform.feature_indices.len()
        {
            continue;
        }
        for (i, &idx) in transform.feature_indices.iter().enumerate() {
            if idx < features.len() && transform.scale[i] != 0.0 {
                features[idx] = (features[idx] - transform.center[i]) / transform.scale[i];
            }
        }
    }
}

// ---------------------------------------------------------------------
// Parsing (LightGBM text model + [transforms] tail)
// ---------------------------------------------------------------------

pub fn parse_model(text: &str) -> Result<WeightModel, String> {
    let mut feature_count = 0usize;
    let mut trees = Vec::new();
    let mut current: Option<Tree> = None;
    let mut in_parameters = false;

    let flush = |current: &mut Option<Tree>, trees: &mut Vec<Tree>| {
        if let Some(tree) = current.take() {
            trees.push(tree);
        }
    };

    for line in text.lines() {
        let line = line.trim_end();
        if line.starts_with('[') {
            // [meta] / [transforms] / ... tail sections: trees are done.
            break;
        }
        if line == "parameters:" {
            in_parameters = true;
            continue;
        }
        if in_parameters {
            continue;
        }
        if let Some(rest) = line.strip_prefix("Tree=") {
            let _ = rest;
            flush(&mut current, &mut trees);
            current = Some(Tree {
                split_feature: Vec::new(),
                threshold: Vec::new(),
                decision_type: Vec::new(),
                left_child: Vec::new(),
                right_child: Vec::new(),
                leaf_value: Vec::new(),
                cat_boundaries: Vec::new(),
                cat_threshold: Vec::new(),
            });
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match &mut current {
            None => {
                if key == "max_feature_idx" {
                    feature_count = value
                        .trim()
                        .parse::<usize>()
                        .map(|v| v + 1)
                        .map_err(|e| format!("max_feature_idx: {e}"))?;
                } else if key == "feature_names" {
                    feature_count = value.split_whitespace().count();
                }
            }
            Some(tree) => match key {
                "split_feature" => tree.split_feature = parse_nums(value)?,
                "threshold" => tree.threshold = parse_nums(value)?,
                "decision_type" => tree.decision_type = parse_nums(value)?,
                "left_child" => tree.left_child = parse_nums(value)?,
                "right_child" => tree.right_child = parse_nums(value)?,
                "leaf_value" => tree.leaf_value = parse_nums(value)?,
                "cat_boundaries" => tree.cat_boundaries = parse_nums(value)?,
                "cat_threshold" => tree.cat_threshold = parse_nums(value)?,
                _ => {}
            },
        }
    }
    flush(&mut current, &mut trees);

    if trees.is_empty() {
        return Err("no trees in model".to_string());
    }
    if feature_count != LEGACY_FEATURE_SIZE && feature_count != MAX_FEATURE_SIZE {
        return Err(format!(
            "unsupported feature count {feature_count} (want {LEGACY_FEATURE_SIZE} or {MAX_FEATURE_SIZE})"
        ));
    }
    for (i, tree) in trees.iter().enumerate() {
        let nodes = tree.split_feature.len();
        if tree.threshold.len() != nodes
            || tree.decision_type.len() != nodes
            || tree.left_child.len() != nodes
            || tree.right_child.len() != nodes
            || tree.leaf_value.is_empty()
        {
            return Err(format!("tree {i}: inconsistent array lengths"));
        }
    }

    let (transforms_enabled, transforms, transforms_compatible) =
        parse_transforms(text, feature_count);
    Ok(WeightModel {
        trees,
        feature_count,
        transforms_enabled,
        transforms,
        transforms_compatible,
    })
}

fn parse_nums<T: std::str::FromStr>(value: &str) -> Result<Vec<T>, String> {
    value
        .split_whitespace()
        .map(|tok| {
            tok.parse::<T>()
                .map_err(|_| format!("bad number {tok:?} in model"))
        })
        .collect()
}

/// Parse the `[transforms]` tail. Returns (enabled, transforms,
/// compatible-with-feature-count). A missing section means disabled
/// (Go `LoadTransformsFromModel`); a present-but-mismatched order
/// means incompatible, which makes prediction fall back.
fn parse_transforms(text: &str, feature_count: usize) -> (bool, Vec<Transform>, bool) {
    let Some(start) = text.find("[transforms]") else {
        return (false, Vec::new(), true);
    };
    let Some(end_rel) = text[start..].find("[/transforms]") else {
        return (true, Vec::new(), false);
    };
    let section = &text[start..start + end_rel];

    let mut enabled = false;
    let mut order: Vec<(usize, String)> = Vec::new();
    // definitions keyed by prefix id: id_type/id_features/id_mean/...
    let mut defs: std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>> =
        std::collections::BTreeMap::new();
    let mut mode = "";
    for raw_line in section.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line {
            "[order]" => mode = "order",
            "[/order]" | "[/definitions]" => mode = "",
            "[definitions]" => mode = "definitions",
            "[transforms]" => {}
            _ => {
                let Some((key, value)) = line.split_once('=') else {
                    continue;
                };
                let (key, value) = (key.trim(), value.trim());
                match mode {
                    "order" => {
                        if let Ok(idx) = key.parse::<usize>() {
                            order.push((idx, value.to_string()));
                        }
                    }
                    "definitions" => {
                        if let Some((id, param)) = key.split_once('_') {
                            defs.entry(id.to_string())
                                .or_default()
                                .insert(param.to_string(), value.to_string());
                        }
                    }
                    _ => {
                        if key == "transform" {
                            enabled = value.eq_ignore_ascii_case("true");
                        }
                    }
                }
            }
        }
    }

    let compatible = order.len() == feature_count
        && order
            .iter()
            .all(|(idx, name)| *idx < MAX_FEATURE_SIZE && FEATURE_ORDER[*idx] == name);

    let mut transforms = Vec::new();
    for params in defs.values() {
        let Some(kind) = params.get("type") else {
            continue;
        };
        let robust = match kind.as_str() {
            "StandardScaler" => false,
            "RobustScaler" => true,
            _ => continue,
        };
        let feature_indices: Vec<usize> = params
            .get("features")
            .map(|v| {
                v.split(',')
                    .filter_map(|t| t.trim().parse::<usize>().ok())
                    .collect()
            })
            .unwrap_or_default();
        let center_key = if robust { "center" } else { "mean" };
        let center: Vec<f64> = params
            .get(center_key)
            .map(|v| {
                v.split(',')
                    .filter_map(|t| t.trim().parse::<f64>().ok())
                    .collect()
            })
            .unwrap_or_default();
        let scale: Vec<f64> = params
            .get("scale")
            .map(|v| {
                v.split(',')
                    .filter_map(|t| t.trim().parse::<f64>().ok())
                    .collect()
            })
            .unwrap_or_default();
        transforms.push(Transform {
            robust,
            feature_indices,
            center,
            scale,
        });
    }
    (enabled, transforms, compatible)
}

pub fn load_model_file(path: &Path) -> Result<WeightModel, String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    parse_model(&text)
}

// ---------------------------------------------------------------------
// Global model slot (one model per process, like Go's GetModel)
// ---------------------------------------------------------------------

static GLOBAL_MODEL: OnceLock<RwLock<Option<Arc<WeightModel>>>> = OnceLock::new();

fn global_slot() -> &'static RwLock<Option<Arc<WeightModel>>> {
    GLOBAL_MODEL.get_or_init(|| RwLock::new(None))
}

pub fn global_model() -> Option<Arc<WeightModel>> {
    global_slot().read().clone()
}

pub fn install_global_model(model: Option<WeightModel>) {
    *global_slot().write() = model.map(Arc::new);
}

/// Load `Model.bin` from `home` into the global slot if present and
/// valid. Returns a status line for logging. Missing/invalid files
/// leave the slot empty (statistical fallback), mirroring Go.
pub fn load_global_model_from_home(home: &Path) -> String {
    let path = home.join(MODEL_FILE_NAME);
    if !path.exists() {
        return format!(
            "no {} in {}; statistical weights",
            MODEL_FILE_NAME,
            home.display()
        );
    }
    match load_model_file(&path) {
        Ok(model) => {
            let desc = format!(
                "loaded {} ({} trees, {} features)",
                path.display(),
                model.tree_count(),
                model.feature_count()
            );
            install_global_model(Some(model));
            desc
        }
        Err(e) => format!("invalid {}: {e}; statistical weights", path.display()),
    }
}

pub fn model_path(home: &Path) -> PathBuf {
    home.join(MODEL_FILE_NAME)
}

/// Validate downloaded model bytes and atomically replace `Model.bin`,
/// then reload the global slot. Mirrors Go `UpdateLgbmModel`
/// (validate on a temp file before committing).
pub fn install_model_bytes(home: &Path, data: &[u8]) -> Result<String, String> {
    if data.is_empty() {
        return Err("empty model download".to_string());
    }
    let text = std::str::from_utf8(data).map_err(|e| format!("model is not text: {e}"))?;
    let model = parse_model(text)?;
    std::fs::create_dir_all(home).map_err(|e| format!("create {}: {e}", home.display()))?;
    let path = model_path(home);
    let tmp = home.join(format!(".{MODEL_FILE_NAME}.tmp"));
    std::fs::write(&tmp, data).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path).map_err(|e| format!("rename to {}: {e}", path.display()))?;
    let desc = format!(
        "installed {} ({} trees, {} features)",
        path.display(),
        model.tree_count(),
        model.feature_count()
    );
    install_global_model(Some(model));
    Ok(desc)
}

// ---------------------------------------------------------------------
// Feature construction (Go prepareFeatures / prepareModelFeatures)
// ---------------------------------------------------------------------

fn hash_string_to_float(s: &str, buckets: u32) -> f64 {
    if s.is_empty() || buckets == 0 {
        return 0.0;
    }
    let mut hash: u32 = 2166136261;
    for &b in s.as_bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(16777619);
    }
    f64::from(hash % buckets + 1)
}

fn bool_to_float(b: bool) -> f64 {
    if b {
        1.0
    } else {
        0.0
    }
}

pub fn prepare_features(input: &ModelInput, now: i64) -> Vec<f64> {
    let upload_mb = input.upload_total;
    let download_mb = input.download_total;
    let duration_minutes = input.connection_duration;
    let last_used_seconds = if input.last_used > 0 {
        (now - input.last_used) as f64
    } else {
        0.0
    };

    let mut features = Vec::with_capacity(MAX_FEATURE_SIZE);
    features.push(input.success as f64);
    features.push(input.failure as f64);
    features.push((input.connect_time as f64).ln_1p());
    features.push((input.latency as f64).ln_1p());
    features.push(upload_mb.ln_1p());
    features.push(input.history_upload_total.ln_1p());
    features.push(input.max_upload_rate.ln_1p());
    features.push(input.history_max_upload_rate.ln_1p());
    features.push(download_mb.ln_1p());
    features.push(input.history_download_total.ln_1p());
    features.push(input.max_download_rate.ln_1p());
    features.push(input.history_max_download_rate.ln_1p());
    features.push(duration_minutes.ln_1p());
    features.push(input.history_connection_duration.ln_1p());
    features.push(last_used_seconds.ln_1p());
    features.push(bool_to_float(input.is_udp));
    features.push(bool_to_float(input.is_tcp));
    features.push(input.loss_rate);
    features.push(input.cumul_loss_rate);
    features.push(extract_asn_feature(&input.dest_ip_asn) as f64);
    features.push(extract_geoip_feature(&input.dest_geo_ip) as f64);
    let address_feature = if !input.host.is_empty() {
        extract_domain_type_feature(&input.host)
    } else if !input.dest_ip.is_empty() {
        extract_ip_feature(&input.dest_ip)
    } else {
        0
    };
    features.push(address_feature as f64);
    let port_feature = extract_port_feature(input.dest_port);
    features.push(port_feature as f64);

    let mut traffic_ratio = 0.0;
    if upload_mb > 0.0 && download_mb > 0.0 {
        traffic_ratio = if upload_mb > download_mb {
            download_mb / upload_mb
        } else {
            -upload_mb / download_mb
        };
    }
    features.push(traffic_ratio);

    let traffic_density = if duration_minutes > 0.0 {
        ((upload_mb + download_mb) / duration_minutes).ln_1p()
    } else {
        0.0
    };
    features.push(traffic_density);

    features.push(derive_connection_type(input.dest_port, address_feature, port_feature) as f64);
    features.push(hash_string_to_float(&input.dest_ip_asn, 500));
    features.push(hash_string_to_float(&input.host, 1000));
    features.push(hash_string_to_float(&input.dest_ip, 10000));
    features.push(
        input
            .dest_geo_ip
            .first()
            .map_or(0.0, |g| hash_string_to_float(g, 200)),
    );
    features.push(extract_exit_region_feature(&input.exit_region) as f64);
    features.push(hash_string_to_float(&input.exit_asn, 500));
    features.truncate(MAX_FEATURE_SIZE);
    features
}

pub fn prepare_model_features(input: &ModelInput, count: usize, now: i64) -> Option<Vec<f64>> {
    if count != LEGACY_FEATURE_SIZE && count != MAX_FEATURE_SIZE {
        return None;
    }
    let mut features = prepare_features(input, now);
    if count == MAX_FEATURE_SIZE {
        return Some(features);
    }
    features.truncate(LEGACY_FEATURE_SIZE);
    features[19] = legacy_extract_asn_feature(&input.dest_ip_asn) as f64;
    features[20] = legacy_extract_geoip_feature(&input.dest_geo_ip) as f64;
    let address = if !input.host.is_empty() {
        legacy_extract_domain_type_feature(&input.host)
    } else if !input.dest_ip.is_empty() {
        legacy_extract_ip_feature(&input.dest_ip)
    } else {
        0
    };
    let port = legacy_extract_port_feature(input.dest_port);
    features[21] = address as f64;
    features[22] = port as f64;
    features[25] = legacy_derive_connection_type(input.dest_port, address, port) as f64;
    Some(features)
}

// --- categorical extractors (v2 / 32-feature) ---

fn asn_number_category(asn_info: &str, base: i32) -> i32 {
    let s = asn_info.strip_prefix("as").unwrap_or(asn_info);
    let digits: String = s.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return 0;
    }
    let Ok(n) = digits.parse::<u64>() else {
        return 0;
    };
    base + match n {
        0..=999 => 1,
        1000..=9999 => 2,
        10000..=49999 => 3,
        50000..=149999 => 4,
        _ => 5,
    }
}

fn extract_asn_feature(asn_info: &str) -> i32 {
    if asn_info.is_empty() {
        return 0;
    }
    let lower = asn_info.to_lowercase();
    for (keyword, category) in tbl::ASN_CATEGORIES {
        if lower.contains(keyword) {
            return *category;
        }
    }
    asn_number_category(&lower, 0)
}

fn geo_hash_category(code: &str, base: i32) -> i32 {
    let mut hash: i64 = 0;
    for r in code.chars() {
        hash = hash * 31 + i64::from(r as u32);
    }
    base + (hash % 20) as i32
}

fn extract_geoip_feature(geo: &[String]) -> i32 {
    let Some(code) = geo.first() else {
        return 0;
    };
    if let Some((_, category)) = tbl::GEO_CATEGORIES.iter().find(|(k, _)| k == code) {
        return *category;
    }
    if !code.is_empty() {
        return 1 + geo_hash_category(code, 0);
    }
    0
}

fn extract_exit_region_feature(region: &str) -> i32 {
    if region.is_empty() {
        return 0;
    }
    let upper = region.to_uppercase();
    if let Some((_, category)) = tbl::GEO_CATEGORIES.iter().find(|(k, _)| *k == upper) {
        return *category;
    }
    1 + geo_hash_category(&upper, 0)
}

fn domain_like(host: &str) -> bool {
    // Go domainRegex `([a-zA-Z0-9-]+)(\.[a-zA-Z0-9-]+)+$` (unanchored
    // at the start): some suffix of the host is label(.label)+.
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    // Find the longest trailing run of valid labels; regex can start
    // mid-label, so the first label of the run only needs a valid
    // suffix — any non-empty valid-char suffix works.
    let valid = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if !valid(labels[labels.len() - 1]) {
        return false;
    }
    labels[..labels.len() - 1]
        .iter()
        .any(|l| l.chars().any(|c| c.is_ascii_alphanumeric() || c == '-'))
        && labels[1..labels.len() - 1].iter().all(|l| valid(l))
}

fn extract_domain_type_feature(host: &str) -> i32 {
    if host.is_empty() {
        return 0;
    }
    let host = host.to_lowercase();
    if host.contains('[') || host.parse::<std::net::IpAddr>().is_ok() {
        return 1;
    }
    for (keywords, category) in [
        (tbl::DNS_SERVICE_KEYWORDS, 104),
        (tbl::API_SERVICE_KEYWORDS, 103),
        (tbl::GAME_KEYWORDS, 101),
        (tbl::COMMUNICATION_KEYWORDS, 102),
        (tbl::STREAMING_KEYWORDS, 100),
    ] {
        if keywords.iter().any(|kw| host.contains(kw)) {
            return category;
        }
    }
    if host.ends_with(".gov") {
        114
    } else if host.ends_with(".edu") {
        115
    } else if host.ends_with(".cn") {
        110
    } else if host.ends_with(".com") {
        111
    } else if host.ends_with(".net") {
        112
    } else if host.ends_with(".org") {
        113
    } else if domain_like(&host) {
        if host.matches('.').count() >= 2 {
            2
        } else {
            3
        }
    } else {
        0
    }
}

fn ip_in_prefix(addr: std::net::IpAddr, prefix: &str) -> bool {
    let Some((net, bits)) = prefix.split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(bits)) = (net.parse::<std::net::IpAddr>(), bits.parse::<u32>()) else {
        return false;
    };
    match (addr, net) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(n)) => {
            if bits > 32 {
                return false;
            }
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            u32::from(a) & mask == u32::from(n) & mask
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(n)) => {
            if bits > 128 {
                return false;
            }
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

fn extract_ip_feature(ip: &str) -> i32 {
    if ip.is_empty() {
        return 0;
    }
    let Ok(addr) = ip.parse::<std::net::IpAddr>() else {
        return 0;
    };
    for (prefix, category) in tbl::PRIVATE_IP_NETWORKS {
        if ip_in_prefix(addr, prefix) {
            return *category;
        }
    }
    if addr.is_ipv4() {
        14
    } else {
        15
    }
}

fn extract_port_feature(port: u16) -> i32 {
    if tbl::DNS_SERVICE_PORTS.contains(&port) {
        return 7;
    }
    if tbl::API_SERVICE_PORTS.contains(&port) {
        return 6;
    }
    if tbl::GAME_SPECIFIC_PORTS.contains(&port) {
        return 1;
    }
    if tbl::COMMUNICATION_PORTS.contains(&port) {
        return 2;
    }
    if let Some((_, category)) = tbl::WELL_KNOWN_PORTS.iter().find(|(p, _)| *p == port) {
        return *category;
    }
    for (min, max, category) in tbl::GAME_COMM_RANGES {
        if port >= *min && port <= *max {
            return match category {
                1 => 3,
                2 => 4,
                3 => 5,
                _ => 0,
            };
        }
    }
    for (min, max, category) in tbl::PORT_RANGES {
        if port >= *min && port <= *max {
            return *category;
        }
    }
    0
}

fn derive_connection_type(port: u16, address_feature: i32, port_feature: i32) -> i32 {
    if address_feature == 104 || port_feature == 7 || tbl::DNS_SERVICE_PORTS.contains(&port) {
        return 7;
    }
    if address_feature == 103 || port_feature == 6 || tbl::API_SERVICE_PORTS.contains(&port) {
        return 6;
    }
    if address_feature == 101
        || address_feature == 102
        || tbl::GAME_SPECIFIC_PORTS.contains(&port)
        || tbl::COMMUNICATION_PORTS.contains(&port)
    {
        return 3;
    }
    if address_feature == 100 {
        return 2;
    }
    if port == 80 || port == 443 || port_feature == 103 || port_feature == 106 {
        return 1;
    }
    if [112, 113, 114, 115].contains(&port_feature) {
        return 4;
    }
    if [20, 21, 22, 989, 990].contains(&port) {
        return 5;
    }
    if tbl::GAME_COMM_RANGES
        .iter()
        .any(|(min, max, _)| port >= *min && port <= *max)
    {
        return 3;
    }
    if port > 10000 && port < 65000 {
        return 3;
    }
    0
}

// --- categorical extractors (legacy / 30-feature, frozen schema) ---

fn legacy_extract_asn_feature(asn_info: &str) -> i32 {
    if asn_info.is_empty() {
        return 0;
    }
    let lower = asn_info.to_lowercase();
    // Most specific (longest) keyword wins, lexicographic tie-break.
    let mut matched = "";
    let mut category = 0;
    for (keyword, value) in tbl::LEGACY_ASN_CATEGORIES {
        if lower.contains(keyword)
            && (keyword.len() > matched.len()
                || (keyword.len() == matched.len() && *keyword < matched))
        {
            matched = keyword;
            category = *value;
        }
    }
    if !matched.is_empty() {
        return category;
    }
    let n = asn_number_category(&lower, 49);
    if n == 49 {
        0
    } else {
        n
    }
}

fn legacy_extract_geoip_feature(geo: &[String]) -> i32 {
    let Some(code) = geo.first() else {
        return 0;
    };
    if let Some((_, category)) = tbl::LEGACY_GEO_CATEGORIES.iter().find(|(k, _)| k == code) {
        return *category;
    }
    if !code.is_empty() {
        return 30 + geo_hash_category(code, 0);
    }
    0
}

fn legacy_extract_domain_type_feature(host: &str) -> i32 {
    if host.is_empty() {
        return 0;
    }
    let host = host.to_lowercase();
    if host.contains('[') || host.parse::<std::net::IpAddr>().is_ok() {
        return 1;
    }
    for (keywords, category) in [
        (tbl::LEGACY_DNS_SERVICE_KEYWORDS, 6),
        (tbl::LEGACY_API_SERVICE_KEYWORDS, 5),
        (tbl::LEGACY_GAME_KEYWORDS, 3),
        (tbl::LEGACY_COMMUNICATION_KEYWORDS, 4),
        (tbl::LEGACY_STREAMING_KEYWORDS, 2),
    ] {
        if keywords.iter().any(|kw| host.contains(kw)) {
            return category;
        }
    }
    if host.ends_with(".gov") {
        14
    } else if host.ends_with(".edu") {
        15
    } else if host.ends_with(".cn") {
        10
    } else if host.ends_with(".com") {
        11
    } else if host.ends_with(".net") {
        12
    } else if host.ends_with(".org") {
        13
    } else if domain_like(&host) {
        if host.matches('.').count() >= 2 {
            30
        } else {
            31
        }
    } else {
        0
    }
}

fn legacy_extract_ip_feature(ip: &str) -> i32 {
    if ip.is_empty() {
        return 0;
    }
    let Ok(addr) = ip.parse::<std::net::IpAddr>() else {
        return 0;
    };
    for (prefix, category) in tbl::LEGACY_PRIVATE_IP_NETWORKS {
        if ip_in_prefix(addr, prefix) {
            return category + 100;
        }
    }
    if addr.is_ipv4() {
        110
    } else {
        111
    }
}

fn legacy_extract_port_feature(port: u16) -> i32 {
    if tbl::LEGACY_DNS_SERVICE_PORTS.contains(&port) {
        return 36;
    }
    if tbl::LEGACY_API_SERVICE_PORTS.contains(&port) {
        return 35;
    }
    if tbl::LEGACY_GAME_SPECIFIC_PORTS.contains(&port) {
        return 30;
    }
    if tbl::LEGACY_COMMUNICATION_PORTS.contains(&port) {
        return 31;
    }
    if let Some((_, category)) = tbl::LEGACY_WELL_KNOWN_PORTS
        .iter()
        .find(|(p, _)| *p == port)
    {
        return *category;
    }
    for (min, max, category) in tbl::LEGACY_GAME_COMM_RANGES {
        if port >= *min && port <= *max {
            return match category {
                1 => 32,
                2 => 33,
                3 => 34,
                _ => 0,
            };
        }
    }
    for (min, max, category) in tbl::LEGACY_PORT_RANGES {
        if port >= *min && port <= *max {
            return *category;
        }
    }
    0
}

fn legacy_derive_connection_type(port: u16, address_feature: i32, port_feature: i32) -> i32 {
    if address_feature == 6 || port_feature == 36 || tbl::LEGACY_DNS_SERVICE_PORTS.contains(&port) {
        return 7;
    }
    if address_feature == 5 || port_feature == 35 || tbl::LEGACY_API_SERVICE_PORTS.contains(&port) {
        return 6;
    }
    if address_feature == 3
        || address_feature == 4
        || tbl::LEGACY_GAME_SPECIFIC_PORTS.contains(&port)
        || tbl::LEGACY_COMMUNICATION_PORTS.contains(&port)
    {
        return 3;
    }
    if address_feature == 2 {
        return 2;
    }
    if port == 80 || port == 443 || port_feature == 4 || port_feature == 7 {
        return 1;
    }
    if [13, 14, 15, 16].contains(&port_feature) {
        return 4;
    }
    if [20, 21, 22, 989, 990].contains(&port) {
        return 5;
    }
    if tbl::LEGACY_GAME_COMM_RANGES
        .iter()
        .any(|(min, max, _)| port >= *min && port <= *max)
    {
        return 3;
    }
    if port > 10000 && port < 65000 {
        return 3;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    const TINY_MODEL: &str = "\
tree
version=v4
num_class=1
num_tree_per_iteration=1
max_feature_idx=29
objective=regression
feature_names=success failure connect_time latency upload_mb history_upload_mb maxuploadrate_kb history_maxuploadrate_kb download_mb history_download_mb maxdownloadrate_kb history_maxdownloadrate_kb duration_minutes history_duration_minutes last_used_seconds is_udp is_tcp loss_rate cumul_loss_rate asn_feature country_feature address_feature port_feature traffic_ratio traffic_density connection_type_feature asn_hash host_hash ip_hash geoip_hash

Tree=0
num_leaves=2
num_cat=1
split_feature=19
split_gain=1
threshold=0
decision_type=1
left_child=-1
right_child=-2
leaf_value=1.5 0.5
cat_boundaries=0 1
cat_threshold=2
is_linear=0
shrinkage=1

Tree=1
num_leaves=2
num_cat=0
split_feature=2
split_gain=1
threshold=1.0
decision_type=2
left_child=-1
right_child=-2
leaf_value=0.25 -0.25
is_linear=0
shrinkage=1

[transforms]
[order]
0=success
1=failure
2=connect_time
3=latency
4=upload_mb
5=history_upload_mb
6=maxuploadrate_kb
7=history_maxuploadrate_kb
8=download_mb
9=history_download_mb
10=maxdownloadrate_kb
11=history_maxdownloadrate_kb
12=duration_minutes
13=history_duration_minutes
14=last_used_seconds
15=is_udp
16=is_tcp
17=loss_rate
18=cumul_loss_rate
19=asn_feature
20=country_feature
21=address_feature
22=port_feature
23=traffic_ratio
24=traffic_density
25=connection_type_feature
26=asn_hash
27=host_hash
28=ip_hash
29=geoip_hash
[/order]
[definitions]
std_type=StandardScaler
std_features=2
std_mean=1.0
std_scale=2.0
[/definitions]
transform=true
[/transforms]
";

    #[test]
    fn parse_and_predict_tiny_model() {
        let model = parse_model(TINY_MODEL).unwrap();
        assert_eq!(model.feature_count(), 30);
        assert_eq!(model.tree_count(), 2);
        // asn_feature=1 is in the bitset (bit 1) -> left leaf 1.5;
        // connect_time feature 3.0 -> transform (3-1)/2=1.0 <= 1.0 -> +0.25.
        let mut features = vec![0.0; 30];
        features[19] = 1.0;
        features[2] = 3.0;
        let mut transformed = features.clone();
        apply_transforms(&mut transformed, &model.transforms);
        assert_eq!(model.predict(&transformed), 1.75);
        // asn_feature=5 not in bitset -> 0.5; connect 5 -> (5-1)/2=2 > 1 -> -0.25.
        features[19] = 5.0;
        features[2] = 5.0;
        let mut transformed = features;
        apply_transforms(&mut transformed, &model.transforms);
        assert_eq!(model.predict(&transformed), 0.25);
    }

    #[test]
    fn predict_weight_falls_back_below_min_samples() {
        let model = parse_model(TINY_MODEL).unwrap();
        let input = ModelInput {
            success: 1,
            ..Default::default()
        };
        assert_eq!(
            model.predict_weight(&input, 1.0, 1_700_000_000),
            (0.0, false)
        );
    }

    #[test]
    fn feature_slots_and_hashes() {
        let input = ModelInput {
            success: 10,
            failure: 2,
            host: "www.youtube.com".to_string(),
            dest_port: 443,
            is_tcp: true,
            ..Default::default()
        };
        let features = prepare_features(&input, 1_700_000_000);
        assert_eq!(features.len(), 32);
        assert_eq!(features[0], 10.0);
        assert_eq!(features[21], 100.0); // streaming keyword
        assert_eq!(features[25], 2.0); // streaming connection type
        let legacy = prepare_model_features(&input, 30, 1_700_000_000).unwrap();
        assert_eq!(legacy.len(), 30);
        assert_eq!(legacy[21], 2.0); // legacy streaming category
        assert!(prepare_model_features(&input, 31, 0).is_none());
    }

    #[test]
    fn hash_matches_fnv1a() {
        // FNV-1a("") is the offset basis, but empty maps to 0.
        assert_eq!(hash_string_to_float("", 500), 0.0);
        // Independently computed: fnv1a32("google") % 1000 + 1.
        assert_eq!(hash_string_to_float("google", 1000), EXPECTED_GOOGLE_HASH);
    }

    const EXPECTED_GOOGLE_HASH: f64 = 575.0;

    /// Cross-check against lib_lightgbm on a real model file:
    /// `MEOW_SMART_MODEL=/path/Model.bin MEOW_SMART_VECS=/path/vecs.json
    /// cargo test -p meow-proxy --lib cross_check -- --ignored`
    /// vecs.json is a JSON array of feature vectors; expected values
    /// come from `MEOW_SMART_EXPECTED` (JSON array of predictions).
    #[test]
    #[ignore]
    fn cross_check_real_model() {
        let model_path = std::env::var("MEOW_SMART_MODEL").expect("MEOW_SMART_MODEL");
        let model = load_model_file(std::path::Path::new(&model_path)).unwrap();
        let vecs: Vec<Vec<f64>> = serde_json::from_str(
            &std::fs::read_to_string(std::env::var("MEOW_SMART_VECS").unwrap()).unwrap(),
        )
        .unwrap();
        let expected: Vec<f64> = serde_json::from_str(
            &std::fs::read_to_string(std::env::var("MEOW_SMART_EXPECTED").unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(vecs.len(), expected.len());
        for (vec, want) in vecs.iter().zip(&expected) {
            let got = model.predict(vec);
            assert!((got - want).abs() < 1e-9, "got {got} want {want}");
        }
    }
}
