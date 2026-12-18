//! `type: smart` proxy group — ported from liuran001/vernesong mihomo
//! `adapter/outboundgroup/smart.go` + `component/smart` (GPL-3.0).
//!
//! Core semantics carried over:
//! * Per-(target, node) connection history: success/failure, connect
//!   time and first-byte latency (EMA), traffic totals and peak rates,
//!   connection duration. At connection end the sample is scored by
//!   [`super::smart_weight::calculate_weight`] — or by the LightGBM
//!   model when `uselightgbm` is on and a model is loaded — and the
//!   stored weight is EMA-smoothed (`(old*2 + new*4) / 6`).
//! * Selection for a target ranks nodes with a stored weight
//!   (>= `AllowedWeight`, time-decayed) first, then pads the candidate
//!   list to 10 with the remaining alive members ordered by
//!   policy-priority factor, then probe delay with `tolerance`
//!   bucketing. Dialing tries candidates in order (first 3 singly,
//!   then parallel batches of 5), like Go's `smartDialBatchBounds`.
//! * `policy-priority: "BE:2;QT:1"` multiplies a node's weight by the
//!   first matching pattern's factor (regex match, substring fallback).
//! * `prefer-asn` keys statistics by destination ASN when an ASN
//!   lookup is installed (see [`set_asn_lookup`]); without one it
//!   degrades to the wildcard-host key, like Go with no ASN data.
//! * `penalize-unstable` is parsed; in liuran001 it only affects
//!   url-test ranking, not smart, so it is inert here too.
//! * `prefer-udp` / `prefer-ipv6` add a ranking penalty to members
//!   that cannot serve UDP / IPv6 in the delay-ordered padding.
//!
//! Not ported (documented divergence): liuran001's later layers —
//! host/node blocking and refusal learning, exit-region probing,
//! slow-transfer eviction, MAD stability bans, TCP loss sampling,
//! prefetch/unwrap pinning caches, and collectdata training export.
//! Statistics persist to `<home>/smart-stats.json` (Go uses a bbolt
//! store keyed by config name; the file format is not shared).

use super::selector_store::SelectorWriter;
use super::smart_lightgbm;
use super::smart_weight::{calculate_weight, time_decay, ModelInput, ALLOWED_WEIGHT};
use super::{DialFailureTracker, UsageTracker};
use async_trait::async_trait;
use meow_common::{
    AdapterType, DelayHistory, GroupDisplay, MeowError, Metadata, Network, ProviderSlot, Proxy,
    ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn, ProxySelection, Result,
};
use parking_lot::{Mutex, RwLock};
use smol_str::SmolStr;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_SELECTED: usize = 10;
const MAX_RETRIES: usize = 5;
const DETERMINISTIC_DIAL_PREFIX: usize = 3;
const PARALLEL_DIALS: usize = 5;
/// Records older than this are dropped on load/save (Go
/// `RecordExpiredTime` = 7 days).
const RECORD_EXPIRED_SECS: i64 = 7 * 24 * 3600;
/// Cap on stored (target, node) records per group; oldest evicted.
const MAX_RECORDS: usize = 8192;

/// Options from the group mapping (Go `SmartOption` +
/// `GroupCommonOption` smart-relevant fields).
#[derive(Clone, Debug, Default)]
pub struct SmartOptions {
    pub policy_priority: String,
    pub use_lightgbm: bool,
    pub collect_data: bool,
    pub sample_rate: f64,
    pub prefer_asn: bool,
    pub tolerance: u16,
    pub sticky: bool,
    pub penalize_unstable: bool,
    pub prefer_udp: bool,
    pub prefer_ipv6: bool,
    pub disable_udp: bool,
}

// ---------------------------------------------------------------------
// ASN lookup hook (prefer-asn)
// ---------------------------------------------------------------------

/// IP -> ASN number lookup installed by the config layer when ASN
/// geodata is available. Without it, `prefer-asn` degrades to
/// wildcard-host keying.
pub type AsnLookup = Arc<dyn Fn(IpAddr) -> Option<u32> + Send + Sync>;

static ASN_LOOKUP: OnceLock<RwLock<Option<AsnLookup>>> = OnceLock::new();

pub fn set_asn_lookup(lookup: Option<AsnLookup>) {
    *ASN_LOOKUP.get_or_init(|| RwLock::new(None)).write() = lookup;
}

fn asn_of(ip: IpAddr) -> Option<u32> {
    ASN_LOOKUP
        .get()
        .and_then(|slot| slot.read().clone())
        .and_then(|lookup| lookup(ip))
}

// ---------------------------------------------------------------------
// Statistics store
// ---------------------------------------------------------------------

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct StatsRecord {
    success: i64,
    failure: i64,
    connect_time: i64,
    latency: i64,
    last_used: i64,
    upload_total: f64,
    download_total: f64,
    max_upload_rate: f64,
    max_download_rate: f64,
    connection_duration: f64,
    weight_tcp: f64,
    weight_udp: f64,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct PersistedStats {
    /// group name -> "target\0node" -> record
    groups: HashMap<String, HashMap<String, StatsRecord>>,
}

struct StatsStore {
    records: Mutex<HashMap<(String, String), StatsRecord>>,
    persist_path: Option<PathBuf>,
    group_name: String,
    dirty: AtomicU64,
}

static PERSIST_LOCK: Mutex<()> = Mutex::new(());

impl StatsStore {
    fn new(group_name: &str, persist_path: Option<PathBuf>) -> Self {
        let mut records = HashMap::new();
        if let Some(path) = &persist_path {
            if let Ok(text) = std::fs::read_to_string(path) {
                if let Ok(persisted) = serde_json::from_str::<PersistedStats>(&text) {
                    if let Some(group) = persisted.groups.get(group_name) {
                        let now = now_secs();
                        for (key, record) in group {
                            if now - record.last_used > RECORD_EXPIRED_SECS {
                                continue;
                            }
                            if let Some((target, node)) = key.split_once('\0') {
                                records
                                    .insert((target.to_string(), node.to_string()), record.clone());
                            }
                        }
                    }
                }
            }
        }
        Self {
            records: Mutex::new(records),
            persist_path,
            group_name: group_name.to_string(),
            dirty: AtomicU64::new(0),
        }
    }

    fn save(&self) {
        let Some(path) = &self.persist_path else {
            return;
        };
        let _guard = PERSIST_LOCK.lock();
        let mut persisted: PersistedStats = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        let now = now_secs();
        let group: HashMap<String, StatsRecord> = self
            .records
            .lock()
            .iter()
            .filter(|(_, r)| now - r.last_used <= RECORD_EXPIRED_SECS)
            .map(|((target, node), r)| (format!("{target}\0{node}"), r.clone()))
            .collect();
        persisted.groups.insert(self.group_name.clone(), group);
        if let Ok(text) = serde_json::to_string(&persisted) {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let tmp = path.with_extension("json.tmp");
            if std::fs::write(&tmp, text).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }

    fn weights_for_target(&self, target: &str, is_udp: bool, now: i64) -> Vec<(String, f64)> {
        let records = self.records.lock();
        let mut out: Vec<(String, f64)> = records
            .iter()
            .filter(|((t, _), _)| t == target)
            .filter_map(|((_, node), r)| {
                let weight = if is_udp { r.weight_udp } else { r.weight_tcp };
                if weight > 0.0 {
                    // Go bestProxyForTargetFrom: minDecay 0.4.
                    Some((node.clone(), weight * time_decay(r.last_used, now, 0.4)))
                } else {
                    None
                }
            })
            .collect();
        out.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        out
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Go `updateEMA`: `(old*2 + new*4) / 6`, or `new` when no history.
fn update_ema_f64(old: f64, new: f64) -> f64 {
    if old > 0.0 {
        (old * 2.0 + new * 4.0) / 6.0
    } else {
        new
    }
}

fn update_ema_i64(old: i64, new: i64) -> i64 {
    if old > 0 {
        (old * 2 + new * 4) / 6
    } else {
        new
    }
}

// ---------------------------------------------------------------------
// policy-priority
// ---------------------------------------------------------------------

struct PriorityRule {
    pattern: String,
    regex: Option<regex::Regex>,
    factor: f64,
}

fn parse_policy_priority(spec: &str, group_name: &str) -> Vec<PriorityRule> {
    let mut rules = Vec::new();
    for pair in spec.split(';') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        // Last unescaped colon separates pattern and factor.
        let bytes = pair.as_bytes();
        let mut idx = None;
        for i in (0..bytes.len()).rev() {
            if bytes[i] == b':' {
                let mut backslashes = 0;
                let mut j = i;
                while j > 0 && bytes[j - 1] == b'\\' {
                    backslashes += 1;
                    j -= 1;
                }
                if backslashes % 2 == 0 {
                    idx = Some(i);
                    break;
                }
            }
        }
        let Some(idx) = idx.filter(|&i| i > 0 && i + 1 < pair.len()) else {
            tracing::warn!(
                "[Smart] {group_name}: invalid policy-priority rule [{pair}], must be 'pattern:factor'"
            );
            continue;
        };
        let pattern_raw = pair[..idx].trim();
        let factor_str = pair[idx + 1..].trim();
        let Ok(factor) = factor_str.parse::<f64>() else {
            tracing::warn!(
                "[Smart] {group_name}: invalid priority factor for pattern [{pattern_raw}]"
            );
            continue;
        };
        if factor <= 0.0 {
            tracing::warn!(
                "[Smart] {group_name}: invalid priority factor [{factor:.2}] for pattern [{pattern_raw}], must be positive"
            );
            continue;
        }
        // Unescape `\<char>` -> `<char>` (Go unescapePattern).
        let mut pattern = String::with_capacity(pattern_raw.len());
        let mut chars = pattern_raw.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    pattern.push(next);
                } else {
                    pattern.push(c);
                }
            } else {
                pattern.push(c);
            }
        }
        let regex = regex::Regex::new(&pattern).ok();
        rules.push(PriorityRule {
            pattern,
            regex,
            factor,
        });
    }
    rules
}

// ---------------------------------------------------------------------
// Target keying
// ---------------------------------------------------------------------

/// Wildcard target for a host: registrable domain (eTLD+1) when the
/// public-suffix list is compiled in, else the last two labels; the
/// host itself when it has no registrable part. Mirrors Go
/// `GetEffectiveTarget` closely enough for statistics keying.
pub fn effective_target(host: &str, dst_ip: Option<IpAddr>) -> String {
    if host.is_empty() {
        return dst_ip.map(|ip| ip.to_string()).unwrap_or_default();
    }
    let host = host.to_lowercase();
    if host.parse::<IpAddr>().is_ok() {
        return host;
    }
    #[cfg(feature = "public-suffix")]
    {
        if let Some(domain) = psl::domain_str(&host) {
            return domain.to_string();
        }
    }
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() >= 2 {
        format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1])
    } else {
        host
    }
}

// ---------------------------------------------------------------------
// The group
// ---------------------------------------------------------------------

pub struct SmartGroup {
    name: SmolStr,
    static_proxies: Vec<Arc<dyn Proxy>>,
    provider_slots: Vec<ProviderSlot>,
    options: SmartOptions,
    priority_rules: Vec<PriorityRule>,
    priority_cache: RwLock<HashMap<String, f64>>,
    fixed: RwLock<Option<SmolStr>>,
    store: Option<SelectorWriter>,
    test_url: String,
    expected_status: String,
    /// Last node a dial actually used (for `now` when not fixed; Go
    /// reports the literal "Smart - Select" until a node is fixed —
    /// panels render that, but meow's API contract expects a member
    /// name, so we report the last-used / best-ranked member).
    last_used_node: RwLock<Option<SmolStr>>,
    stats: Arc<StatsStore>,
    health: ProxyHealth,
    display: GroupDisplay,
    usage: UsageTracker,
    dial_failures: DialFailureTracker,
}

impl SmartGroup {
    pub fn new_with_providers(
        name: &str,
        proxies: Vec<Arc<dyn Proxy>>,
        options: SmartOptions,
        slots: Vec<ProviderSlot>,
    ) -> Self {
        let priority_rules = parse_policy_priority(&options.policy_priority, name);
        Self {
            name: SmolStr::from(name),
            static_proxies: proxies,
            provider_slots: slots,
            options,
            priority_rules,
            priority_cache: RwLock::new(HashMap::new()),
            fixed: RwLock::new(None),
            store: None,
            test_url: "https://www.gstatic.com/generate_204".to_string(),
            expected_status: String::new(),
            last_used_node: RwLock::new(None),
            stats: Arc::new(StatsStore::new(name, None)),
            health: ProxyHealth::new(),
            display: GroupDisplay::default(),
            usage: UsageTracker::new(),
            dial_failures: DialFailureTracker::new(),
        }
    }

    #[must_use]
    pub fn with_runtime_options(
        mut self,
        test_url: String,
        expected_status: String,
        store: Option<SelectorWriter>,
    ) -> Self {
        self.test_url = test_url;
        self.expected_status = expected_status;
        self.store = store;
        self
    }

    #[must_use]
    pub fn with_display(mut self, display: GroupDisplay) -> Self {
        self.display = display;
        self
    }

    /// Attach the statistics persistence file (`<home>/smart-stats.json`).
    #[must_use]
    pub fn with_stats_path(mut self, path: Option<PathBuf>) -> Self {
        self.stats = Arc::new(StatsStore::new(&self.name, path));
        self
    }

    fn priority_factor(&self, proxy_name: &str) -> f64 {
        if self.priority_rules.is_empty() {
            return 1.0;
        }
        if let Some(factor) = self.priority_cache.read().get(proxy_name) {
            return *factor;
        }
        let mut factor = 1.0;
        for rule in &self.priority_rules {
            let matched = match &rule.regex {
                Some(regex) => regex.is_match(proxy_name),
                None => proxy_name.contains(&rule.pattern),
            };
            if matched {
                factor = rule.factor;
                break;
            }
        }
        self.priority_cache
            .write()
            .insert(proxy_name.to_string(), factor);
        factor
    }

    fn member_proxy_list(&self) -> Vec<Arc<dyn Proxy>> {
        let mut out: Vec<Arc<dyn Proxy>> = self.static_proxies.iter().map(Arc::clone).collect();
        for slot in &self.provider_slots {
            out.extend(slot.read().iter().map(Arc::clone));
        }
        out
    }

    fn contains_name(&self, name: &str) -> bool {
        self.static_proxies.iter().any(|p| p.name() == name)
            || self
                .provider_slots
                .iter()
                .any(|slot| slot.read().iter().any(|p| p.name() == name))
    }

    fn effective_fixed(&self) -> Option<SmolStr> {
        match self.fixed.read().clone() {
            Some(name) if !name.is_empty() => Some(name),
            Some(_) => None,
            None => self
                .store
                .as_ref()
                .and_then(|store| store.get(&self.name))
                .filter(|v| !v.is_empty())
                .map(SmolStr::from),
        }
    }

    fn any_member(&self, pred: impl Fn(&Arc<dyn Proxy>) -> bool) -> bool {
        self.static_proxies.iter().any(&pred)
            || self
                .provider_slots
                .iter()
                .any(|slot| slot.read().iter().any(&pred))
    }

    /// Statistics key for this flow: ASN when `prefer-asn` and an ASN
    /// lookup resolves the destination, else the wildcard target.
    fn target_key(&self, metadata: &Metadata) -> String {
        let wildcard = effective_target(&metadata.host, metadata.dst_ip);
        if self.options.prefer_asn {
            if let Some(ip) = metadata.dst_ip {
                if let Some(asn) = asn_of(ip) {
                    return format!("AS{asn}");
                }
            }
        }
        wildcard
    }

    /// Candidate members in dial order (Go `filterProxies` core):
    /// weighted nodes for the target first, padded with the rest by
    /// priority factor then tolerance-bucketed delay.
    fn select_candidates(&self, metadata: &Metadata, is_udp: bool) -> Vec<Arc<dyn Proxy>> {
        let all = self.member_proxy_list();
        if all.is_empty() {
            return Vec::new();
        }
        if let Some(fixed) = self.effective_fixed() {
            if let Some(proxy) = all.iter().find(|p| p.name() == fixed.as_str()) {
                return vec![Arc::clone(proxy)];
            }
        }
        let target = self.target_key(metadata);
        let weighted = self.stats.weights_for_target(&target, is_udp, now_secs());
        let by_name: HashMap<&str, &Arc<dyn Proxy>> = all.iter().map(|p| (p.name(), p)).collect();

        let mut selected: Vec<Arc<dyn Proxy>> = Vec::new();
        let mut used: Vec<String> = Vec::new();
        for (name, weight) in &weighted {
            if *weight < ALLOWED_WEIGHT {
                continue;
            }
            let Some(proxy) = by_name.get(name.as_str()) else {
                continue;
            };
            if !proxy.alive_for_url(&self.test_url) || (is_udp && !proxy.support_udp()) {
                continue;
            }
            used.push(name.clone());
            selected.push(Arc::clone(proxy));
        }
        if selected.len() >= MAX_SELECTED {
            selected.truncate(MAX_SELECTED);
            return selected;
        }

        // Pad with remaining alive members: priority factor desc, then
        // delay with tolerance bucketing, then declaration order.
        let has_priority = !self.priority_rules.is_empty();
        let mut ranked: Vec<(usize, &Arc<dyn Proxy>, u16, f64)> = all
            .iter()
            .enumerate()
            .filter(|(_, p)| !used.iter().any(|n| n == p.name()))
            .map(|(index, p)| {
                let mut delay = p.last_delay_for_url(&self.test_url);
                // Capability penalties (Go AddCapabilityPenalty, simplified
                // to the member's declared capabilities).
                if self.options.prefer_udp && !p.support_udp() {
                    delay = delay.saturating_add(300);
                }
                if self.options.prefer_ipv6 && !member_supports_ipv6(p) {
                    delay = delay.saturating_add(300);
                }
                let factor = if has_priority {
                    self.priority_factor(p.name())
                } else {
                    1.0
                };
                (index, p, delay, factor)
            })
            .collect();
        let tolerance = self.options.tolerance;
        ranked.sort_by(|a, b| {
            if has_priority && a.3 != b.3 {
                return b.3.total_cmp(&a.3);
            }
            if tolerance > 0 && a.2.abs_diff(b.2) <= tolerance {
                return a.0.cmp(&b.0);
            }
            a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0))
        });
        for (_, proxy, _, _) in &ranked {
            if selected.len() >= MAX_SELECTED {
                break;
            }
            if proxy.alive_for_url(&self.test_url) && (!is_udp || proxy.support_udp()) {
                selected.push(Arc::clone(proxy));
            }
        }
        if selected.is_empty() {
            // Last resort: ranked order regardless of aliveness, so the
            // real network error surfaces (Go's fallback layers).
            for (_, proxy, _, _) in &ranked {
                if selected.len() >= MAX_SELECTED {
                    break;
                }
                if !is_udp || proxy.support_udp() {
                    selected.push(Arc::clone(proxy));
                }
            }
        }
        if selected.is_empty() {
            selected = all.into_iter().take(MAX_SELECTED).collect();
        }
        selected
    }

    fn pick(&self, metadata: &Metadata, is_udp: bool) -> Option<Arc<dyn Proxy>> {
        self.select_candidates(metadata, is_udp).into_iter().next()
    }

    fn current_proxy(&self) -> Option<Arc<dyn Proxy>> {
        let all = self.member_proxy_list();
        if let Some(fixed) = self.effective_fixed() {
            if let Some(proxy) = all.iter().find(|p| p.name() == fixed.as_str()) {
                return Some(Arc::clone(proxy));
            }
        }
        if let Some(last) = self.last_used_node.read().clone() {
            if let Some(proxy) = all.iter().find(|p| p.name() == last.as_str()) {
                return Some(Arc::clone(proxy));
            }
        }
        // No dial yet: best delay-ranked alive member, else first.
        let metadata = Metadata::default();
        self.pick(&metadata, false)
            .or_else(|| all.into_iter().next())
    }

    /// Record one finished (or failed) connection into the statistics
    /// store and rescore the node (Go `recordConnectionStats` core).
    #[allow(clippy::too_many_arguments)]
    fn record_connection(
        &self,
        metadata: &Metadata,
        proxy: &Arc<dyn Proxy>,
        connect_time_ms: i64,
        latency_ms: i64,
        upload_bytes: u64,
        download_bytes: u64,
        max_upload_rate_kb: f64,
        max_download_rate_kb: f64,
        duration: Duration,
        failed: bool,
    ) {
        // Reject-family members carry no statistics (Go skips
        // Compatible/Reject/Pass/RejectDrop).
        if matches!(
            proxy.adapter_type(),
            AdapterType::Reject | AdapterType::Pass
        ) {
            return;
        }
        // Probe traffic to the test URL host is not user traffic.
        if let Some(test_host) = test_url_host(&self.test_url) {
            if metadata.host.eq_ignore_ascii_case(&test_host) {
                return;
            }
        }
        let target = self.target_key(metadata);
        if target.is_empty() {
            return;
        }
        let is_udp = metadata.network == Network::Udp;
        let priority_factor = self.priority_factor(proxy.name());
        let now = now_secs();
        let upload_mb = upload_bytes as f64 / (1024.0 * 1024.0);
        let download_mb = download_bytes as f64 / (1024.0 * 1024.0);
        let duration_minutes = duration.as_secs_f64() / 60.0;

        {
            let mut records = self.stats.records.lock();
            if records.len() >= MAX_RECORDS
                && !records.contains_key(&(target.clone(), proxy.name().to_string()))
            {
                // Evict the oldest record.
                if let Some(oldest) = records
                    .iter()
                    .min_by_key(|(_, r)| r.last_used)
                    .map(|(k, _)| k.clone())
                {
                    records.remove(&oldest);
                }
            }
            let record = records
                .entry((target, proxy.name().to_string()))
                .or_default();
            if failed {
                record.failure += 1;
            } else {
                record.success += 1;
            }
            if connect_time_ms > 0 {
                record.connect_time = update_ema_i64(record.connect_time, connect_time_ms);
            }
            if latency_ms > 0 {
                record.latency = update_ema_i64(record.latency, latency_ms);
            }
            let history_upload = record.upload_total;
            let history_download = record.download_total;
            let history_max_upload = record.max_upload_rate;
            let history_max_download = record.max_download_rate;
            let history_duration = record.connection_duration;
            record.upload_total += upload_mb;
            record.download_total += download_mb;
            if max_upload_rate_kb > record.max_upload_rate {
                record.max_upload_rate = max_upload_rate_kb;
            }
            if max_download_rate_kb > record.max_download_rate {
                record.max_download_rate = max_download_rate_kb;
            }
            if duration_minutes > 0.0 {
                record.connection_duration =
                    update_ema_f64(record.connection_duration, duration_minutes);
            }

            let input = ModelInput {
                success: record.success,
                failure: record.failure,
                connect_time: record.connect_time,
                latency: record.latency,
                upload_total: upload_mb,
                history_upload_total: history_upload,
                max_upload_rate: max_upload_rate_kb,
                history_max_upload_rate: history_max_upload,
                download_total: download_mb,
                history_download_total: history_download,
                max_download_rate: max_download_rate_kb,
                history_max_download_rate: history_max_download,
                connection_duration: duration_minutes,
                history_connection_duration: history_duration,
                last_used: record.last_used,
                is_udp,
                is_tcp: !is_udp,
                connection_failed: failed,
                dest_ip_asn: metadata
                    .dst_ip
                    .and_then(asn_of)
                    .map(|asn| format!("AS{asn}"))
                    .unwrap_or_default(),
                host: metadata.host.to_string(),
                dest_ip: metadata.dst_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                dest_port: metadata.dst_port,
                group_name: self.name.to_string(),
                node_name: proxy.name().to_string(),
                ..Default::default()
            };
            let (weight, _predicted) = if self.options.use_lightgbm {
                match smart_lightgbm::global_model() {
                    Some(model) => model.predict_weight(&input, priority_factor, now),
                    None => calculate_weight(&input, priority_factor, now),
                }
            } else {
                calculate_weight(&input, priority_factor, now)
            };
            if is_udp {
                record.weight_udp = update_ema_f64(record.weight_udp, weight);
            } else {
                record.weight_tcp = update_ema_f64(record.weight_tcp, weight);
            }
            record.last_used = now;
        }
        // Persist at most every 32 records; the file is a cache, not a
        // journal.
        if self.stats.dirty.fetch_add(1, Ordering::Relaxed) % 32 == 31 {
            self.stats.save();
        }
    }
}

fn member_supports_ipv6(proxy: &Arc<dyn Proxy>) -> bool {
    // No capability probe surface in meow; treat a member whose server
    // address is an IPv6 literal as IPv6-capable, others as unknown =
    // capable, so the penalty only bites on explicit IPv4 literals.
    let addr = proxy.addr();
    if addr.is_empty() {
        return true;
    }
    let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h);
    let host = host.trim_matches(|c| c == '[' || c == ']');
    !matches!(host.parse::<IpAddr>(), Ok(IpAddr::V4(_)))
}

fn test_url_host(url: &str) -> Option<String> {
    let after_scheme = url.split("://").nth(1)?;
    let host = after_scheme.split(['/', ':', '?', '#']).next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_lowercase())
    }
}

/// Go `smartDialBatchBounds`: pinned/single candidate dials singly;
/// otherwise first 3 singly, then parallel batches of 5.
fn dial_batch_bounds(total: usize, iteration: usize, pinned: bool) -> (usize, usize) {
    if total == 0 {
        return (0, 0);
    }
    if pinned {
        if iteration >= total {
            return (0, 0);
        }
        return (iteration, iteration + 1);
    }
    if total == 1 {
        return (0, 1);
    }
    if iteration < DETERMINISTIC_DIAL_PREFIX {
        if iteration >= total {
            return (0, 0);
        }
        return (iteration, iteration + 1);
    }
    let begin =
        DETERMINISTIC_DIAL_PREFIX + (iteration - DETERMINISTIC_DIAL_PREFIX) * PARALLEL_DIALS;
    if begin >= total {
        return (0, 0);
    }
    (begin, (begin + PARALLEL_DIALS).min(total))
}

// ---------------------------------------------------------------------
// Connection wrappers (traffic / latency / duration accounting)
// ---------------------------------------------------------------------

struct ConnAccounting {
    group: Arc<SmartGroupInner>,
    proxy: Arc<dyn Proxy>,
    metadata: Metadata,
    connect_time_ms: i64,
    started: Instant,
    upload: AtomicU64,
    download: AtomicU64,
    peak_upload_rate_kb: Mutex<f64>,
    peak_download_rate_kb: Mutex<f64>,
    window_start: Mutex<Instant>,
    window_upload: AtomicU64,
    window_download: AtomicU64,
    first_read_latency_ms: AtomicI64,
    finished: std::sync::atomic::AtomicBool,
}

/// Weak-ish handle back to the group for accounting callbacks. The
/// group itself is shared via `Arc<dyn Proxy>` in the routing table;
/// accounting holds the stats-relevant parts directly instead.
struct SmartGroupInner {
    name: SmolStr,
    options: SmartOptions,
    priority_rules: Vec<PriorityRule>,
    stats: Arc<StatsStore>,
    test_url: String,
}

impl ConnAccounting {
    fn note_bytes(&self, upload: u64, download: u64) {
        if upload > 0 {
            self.upload.fetch_add(upload, Ordering::Relaxed);
            self.window_upload.fetch_add(upload, Ordering::Relaxed);
        }
        if download > 0 {
            self.download.fetch_add(download, Ordering::Relaxed);
            self.window_download.fetch_add(download, Ordering::Relaxed);
        }
        // Peak rate over >=1s windows (approximation of Go's sampler).
        let mut window_start = self.window_start.lock();
        let elapsed = window_start.elapsed();
        if elapsed >= Duration::from_secs(1) {
            let secs = elapsed.as_secs_f64();
            let up_kb = self.window_upload.swap(0, Ordering::Relaxed) as f64 / 1024.0 / secs;
            let down_kb = self.window_download.swap(0, Ordering::Relaxed) as f64 / 1024.0 / secs;
            let mut peak = self.peak_upload_rate_kb.lock();
            if up_kb > *peak {
                *peak = up_kb;
            }
            drop(peak);
            let mut peak = self.peak_download_rate_kb.lock();
            if down_kb > *peak {
                *peak = down_kb;
            }
            drop(peak);
            *window_start = Instant::now();
        }
    }

    fn finish(&self, failed: bool) {
        if self.finished.swap(true, Ordering::SeqCst) {
            return;
        }
        let duration = self.started.elapsed();
        // Flush the final partial window into the peak rates.
        let secs = duration.as_secs_f64().max(0.001);
        let avg_up = self.upload.load(Ordering::Relaxed) as f64 / 1024.0 / secs;
        let avg_down = self.download.load(Ordering::Relaxed) as f64 / 1024.0 / secs;
        let peak_up = (*self.peak_upload_rate_kb.lock()).max(avg_up);
        let peak_down = (*self.peak_download_rate_kb.lock()).max(avg_down);
        self.group.record(
            &self.metadata,
            &self.proxy,
            self.connect_time_ms,
            self.first_read_latency_ms.load(Ordering::Relaxed),
            self.upload.load(Ordering::Relaxed),
            self.download.load(Ordering::Relaxed),
            peak_up,
            peak_down,
            duration,
            failed,
        );
    }
}

impl SmartGroupInner {
    fn priority_factor(&self, proxy_name: &str) -> f64 {
        for rule in &self.priority_rules {
            let matched = match &rule.regex {
                Some(regex) => regex.is_match(proxy_name),
                None => proxy_name.contains(&rule.pattern),
            };
            if matched {
                return rule.factor;
            }
        }
        1.0
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        metadata: &Metadata,
        proxy: &Arc<dyn Proxy>,
        connect_time_ms: i64,
        latency_ms: i64,
        upload_bytes: u64,
        download_bytes: u64,
        max_upload_rate_kb: f64,
        max_download_rate_kb: f64,
        duration: Duration,
        failed: bool,
    ) {
        // Reuse the group's recording logic via a temporary view: the
        // fields it needs are exactly the ones mirrored here.
        let view = SmartGroup {
            name: self.name.clone(),
            static_proxies: Vec::new(),
            provider_slots: Vec::new(),
            options: self.options.clone(),
            priority_rules: Vec::new(),
            priority_cache: RwLock::new(HashMap::new()),
            fixed: RwLock::new(None),
            store: None,
            test_url: self.test_url.clone(),
            expected_status: String::new(),
            last_used_node: RwLock::new(None),
            stats: Arc::clone(&self.stats),
            health: ProxyHealth::new(),
            display: GroupDisplay::default(),
            usage: UsageTracker::new(),
            dial_failures: DialFailureTracker::new(),
        };
        // Priority factor must come from the real rules, not the view's
        // empty set: temporarily seed the cache.
        view.priority_cache
            .write()
            .insert(proxy.name().to_string(), self.priority_factor(proxy.name()));
        view.record_connection(
            metadata,
            proxy,
            connect_time_ms,
            latency_ms,
            upload_bytes,
            download_bytes,
            max_upload_rate_kb,
            max_download_rate_kb,
            duration,
            failed,
        );
    }
}

struct SmartConn {
    conn: Box<dyn ProxyConn>,
    accounting: Arc<ConnAccounting>,
}

impl AsyncRead for SmartConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.conn).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let read = buf.filled().len() - before;
            if read > 0 {
                if this
                    .accounting
                    .first_read_latency_ms
                    .load(Ordering::Relaxed)
                    == 0
                {
                    this.accounting.first_read_latency_ms.store(
                        this.accounting.started.elapsed().as_millis() as i64,
                        Ordering::Relaxed,
                    );
                }
                this.accounting.note_bytes(0, read as u64);
            }
        }
        poll
    }
}

impl AsyncWrite for SmartConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.conn).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                this.accounting.note_bytes(*n as u64, 0);
            }
        }
        poll
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.conn).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                this.accounting.note_bytes(*n as u64, 0);
            }
        }
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.conn.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().conn).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().conn).poll_shutdown(cx)
    }
}

impl ProxyConn for SmartConn {
    fn remote_destination(&self) -> String {
        self.conn.remote_destination()
    }

    fn preferred_bulk_write_size(&self) -> Option<usize> {
        self.conn.preferred_bulk_write_size()
    }
    // can_split stays false: split halves would bypass accounting.
}

impl Drop for SmartConn {
    fn drop(&mut self) {
        self.accounting.finish(false);
    }
}

struct SmartPacketConn {
    conn: Box<dyn ProxyPacketConn>,
    accounting: Arc<ConnAccounting>,
}

#[async_trait]
impl ProxyPacketConn for SmartPacketConn {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let (n, addr) = self.conn.read_packet(buf).await?;
        if n > 0 {
            if self
                .accounting
                .first_read_latency_ms
                .load(Ordering::Relaxed)
                == 0
            {
                self.accounting.first_read_latency_ms.store(
                    self.accounting.started.elapsed().as_millis() as i64,
                    Ordering::Relaxed,
                );
            }
            self.accounting.note_bytes(0, n as u64);
        }
        Ok((n, addr))
    }

    async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> Result<usize> {
        let n = self.conn.write_packet(buf, addr).await?;
        if n > 0 {
            self.accounting.note_bytes(n as u64, 0);
        }
        Ok(n)
    }

    fn local_addr(&self) -> Result<SocketAddr> {
        self.conn.local_addr()
    }

    fn close(&self) -> Result<()> {
        self.accounting.finish(false);
        self.conn.close()
    }

    fn controller_closed(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.conn.controller_closed()
    }

    async fn writes_quiesced(&self) {
        self.conn.writes_quiesced().await;
    }
}

impl Drop for SmartPacketConn {
    fn drop(&mut self) {
        self.accounting.finish(false);
    }
}

impl SmartGroup {
    fn accounting(
        &self,
        proxy: &Arc<dyn Proxy>,
        metadata: &Metadata,
        connect_time_ms: i64,
    ) -> Arc<ConnAccounting> {
        Arc::new(ConnAccounting {
            group: Arc::new(SmartGroupInner {
                name: self.name.clone(),
                options: self.options.clone(),
                priority_rules: self
                    .priority_rules
                    .iter()
                    .map(|r| PriorityRule {
                        pattern: r.pattern.clone(),
                        regex: r.regex.clone(),
                        factor: r.factor,
                    })
                    .collect(),
                stats: Arc::clone(&self.stats),
                test_url: self.test_url.clone(),
            }),
            proxy: Arc::clone(proxy),
            metadata: metadata.clone(),
            connect_time_ms,
            started: Instant::now(),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            peak_upload_rate_kb: Mutex::new(0.0),
            peak_download_rate_kb: Mutex::new(0.0),
            window_start: Mutex::new(Instant::now()),
            window_upload: AtomicU64::new(0),
            window_download: AtomicU64::new(0),
            first_read_latency_ms: AtomicI64::new(0),
            finished: std::sync::atomic::AtomicBool::new(false),
        })
    }
}

#[async_trait]
impl ProxyAdapter for SmartGroup {
    fn name(&self) -> &str {
        &self.name
    }

    fn adapter_type(&self) -> AdapterType {
        AdapterType::Smart
    }

    fn addr(&self) -> &str {
        ""
    }

    fn support_udp(&self) -> bool {
        if self.options.disable_udp {
            return false;
        }
        self.any_member(|p| p.support_udp())
    }

    async fn dial_tcp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyConn>> {
        self.usage.touch_user_traffic(metadata);
        let candidates = self.select_candidates(metadata, false);
        if candidates.is_empty() {
            return Err(MeowError::Proxy("no proxy available".into()));
        }
        let pinned = self.effective_fixed().is_some() || candidates.len() == 1;
        let mut final_err: Option<MeowError> = None;
        for iteration in 0..MAX_RETRIES {
            let (begin, end) = dial_batch_bounds(candidates.len(), iteration, pinned);
            if begin == end {
                break;
            }
            let batch = &candidates[begin..end];
            if batch.len() == 1 {
                let proxy = &batch[0];
                let started = Instant::now();
                let attempt = super::DialAttempt::new(&self.name, &self.dial_failures, proxy);
                match attempt.run(proxy.dial_tcp(metadata)).await {
                    Ok(conn) => {
                        let connect_ms = started.elapsed().as_millis() as i64;
                        *self.last_used_node.write() = Some(SmolStr::from(proxy.name()));
                        let accounting = self.accounting(proxy, metadata, connect_ms);
                        return Ok(Box::new(SmartConn { conn, accounting }));
                    }
                    Err(err) => {
                        self.record_connection(
                            metadata,
                            proxy,
                            started.elapsed().as_millis() as i64,
                            0,
                            0,
                            0,
                            0.0,
                            0.0,
                            started.elapsed(),
                            true,
                        );
                        final_err = Some(err);
                    }
                }
            } else {
                // Parallel batch: first success wins, losers are dropped
                // (their dials are cancelled by dropping the futures).
                let mut futures: Vec<_> = batch
                    .iter()
                    .map(|proxy| {
                        let proxy = Arc::clone(proxy);
                        let metadata = metadata.clone();
                        Box::pin(async move {
                            let started = Instant::now();
                            let result = proxy.dial_tcp(&metadata).await;
                            (proxy, started.elapsed(), result)
                        })
                    })
                    .collect();
                loop {
                    if futures.is_empty() {
                        break;
                    }
                    let (result, _index, rest) = futures::future::select_all(futures).await;
                    futures = rest;
                    let (proxy, elapsed, dial_result) = result;
                    match dial_result {
                        Ok(conn) => {
                            let attempt =
                                super::DialAttempt::new(&self.name, &self.dial_failures, &proxy);
                            // Record the pick for chain attribution.
                            let _ = attempt.run(async { Ok::<(), MeowError>(()) }).await;
                            *self.last_used_node.write() = Some(SmolStr::from(proxy.name()));
                            let accounting =
                                self.accounting(&proxy, metadata, elapsed.as_millis() as i64);
                            return Ok(Box::new(SmartConn { conn, accounting }));
                        }
                        Err(err) => {
                            self.record_connection(
                                metadata,
                                &proxy,
                                elapsed.as_millis() as i64,
                                0,
                                0,
                                0,
                                0.0,
                                0.0,
                                elapsed,
                                true,
                            );
                            final_err = Some(err);
                        }
                    }
                }
            }
        }
        Err(final_err.unwrap_or_else(|| MeowError::Proxy("no proxy available".into())))
    }

    async fn dial_udp(&self, metadata: &Metadata) -> Result<Box<dyn ProxyPacketConn>> {
        if self.options.disable_udp {
            return Err(MeowError::Proxy("UDP disabled for smart group".into()));
        }
        self.usage.touch_user_traffic(metadata);
        let lease_key = self as *const Self as usize;
        let leased = super::udp_pick_with_lease(lease_key, || self.pick(metadata, true));
        let mut candidates = self.select_candidates(metadata, true);
        if let Some(leased) = leased {
            candidates.retain(|p| p.name() != leased.name());
            candidates.insert(0, leased);
        }
        if candidates.is_empty() {
            return Err(MeowError::Proxy("no proxy available".into()));
        }
        let mut final_err: Option<MeowError> = None;
        for proxy in candidates.iter().take(MAX_SELECTED) {
            let started = Instant::now();
            let attempt = super::DialAttempt::new(&self.name, &self.dial_failures, proxy);
            match attempt.run(proxy.dial_udp(metadata)).await {
                Ok(conn) => {
                    let connect_ms = started.elapsed().as_millis() as i64;
                    *self.last_used_node.write() = Some(SmolStr::from(proxy.name()));
                    let accounting = self.accounting(proxy, metadata, connect_ms);
                    return Ok(Box::new(SmartPacketConn { conn, accounting }));
                }
                Err(err) => {
                    self.record_connection(
                        metadata,
                        proxy,
                        started.elapsed().as_millis() as i64,
                        0,
                        0,
                        0,
                        0.0,
                        0.0,
                        started.elapsed(),
                        true,
                    );
                    final_err = Some(err);
                }
            }
        }
        Err(final_err.unwrap_or_else(|| MeowError::Proxy("no proxy available".into())))
    }

    fn unwrap_proxy(&self, metadata: &Metadata, touch: bool) -> Option<Arc<dyn Proxy>> {
        if touch {
            self.usage.touch_user_traffic(metadata);
        }
        let is_udp = metadata.network == Network::Udp;
        if is_udp && touch {
            let lease_key = self as *const Self as usize;
            return super::udp_pick_with_lease(lease_key, || self.pick(metadata, true));
        }
        self.pick(metadata, is_udp)
    }

    fn health(&self) -> &ProxyHealth {
        &self.health
    }
}

impl Proxy for SmartGroup {
    fn alive(&self) -> bool {
        self.health.alive() && self.any_member(|p| p.alive())
    }

    fn alive_for_url(&self, url: &str) -> bool {
        self.health.alive() && self.any_member(|p| p.alive_for_url(url))
    }

    fn last_delay(&self) -> u16 {
        self.current_proxy().map_or(0, |p| p.last_delay())
    }

    fn last_delay_for_url(&self, url: &str) -> u16 {
        self.current_proxy()
            .map_or(0, |p| p.last_delay_for_url(url))
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.current_proxy()
            .map(|p| p.delay_history())
            .unwrap_or_default()
    }

    fn members(&self) -> Option<Vec<String>> {
        Some(
            self.member_proxy_list()
                .iter()
                .map(|p| p.name().to_string())
                .collect(),
        )
    }

    fn member_proxies(&self) -> Option<Vec<Arc<dyn Proxy>>> {
        Some(self.member_proxy_list())
    }

    fn current(&self) -> Option<String> {
        // Go Now(): the fixed node, else "Smart - Select". meow panels
        // expect a member name; report fixed / last-used / best pick.
        self.current_proxy().map(|p| p.name().to_string())
    }

    fn selection(&self) -> Option<&dyn ProxySelection> {
        Some(self)
    }

    fn test_url(&self) -> Option<&str> {
        Some(&self.test_url)
    }

    fn expected_status(&self) -> Option<&str> {
        Some(&self.expected_status)
    }

    fn group_display(&self) -> Option<&GroupDisplay> {
        Some(&self.display)
    }

    fn usage_generation(&self) -> u64 {
        self.usage.generation()
    }
}

#[async_trait]
impl ProxySelection for SmartGroup {
    async fn set(&self, name: &str) -> Result<()> {
        if !self.contains_name(name) {
            return Err(MeowError::Proxy("proxy not exist".into()));
        }
        self.force_set(Some(name));
        Ok(())
    }

    fn force_set(&self, name: Option<&str>) {
        *self.fixed.write() = Some(name.map_or_else(SmolStr::default, SmolStr::from));
        if let Some(store) = &self.store {
            store.set(&self.name, name.unwrap_or(""));
        }
    }

    fn fixed(&self) -> Option<String> {
        Some(
            self.effective_fixed()
                .map_or_else(String::new, |n| n.to_string()),
        )
    }

    fn can_unfix(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::test_support::MockProxy;

    fn group_with(members: Vec<Arc<dyn Proxy>>, options: SmartOptions) -> SmartGroup {
        SmartGroup::new_with_providers("smart-test", members, options, Vec::new())
    }

    #[test]
    fn policy_priority_parsing_and_factor() {
        let rules = parse_policy_priority("BE:2;QT:1", "g");
        assert_eq!(rules.len(), 2);
        let group = group_with(
            Vec::new(),
            SmartOptions {
                policy_priority: "BE:2;QT:1".to_string(),
                ..Default::default()
            },
        );
        assert_eq!(group.priority_factor("BE node 1"), 2.0);
        assert_eq!(group.priority_factor("QT node 1"), 1.0);
        assert_eq!(group.priority_factor("other"), 1.0);
        // Invalid rules are skipped with a warning, not an error.
        assert_eq!(parse_policy_priority("BE;QT:x;HK:-1;:3", "g").len(), 0);
    }

    #[test]
    fn cold_candidates_rank_by_priority_then_delay() {
        let slow_be = MockProxy::new("BE slow");
        slow_be.set_delay(500);
        let fast_qt = MockProxy::new("QT fast");
        fast_qt.set_delay(50);
        let group = group_with(
            vec![slow_be as Arc<dyn Proxy>, fast_qt as Arc<dyn Proxy>],
            SmartOptions {
                policy_priority: "BE:2;QT:1".to_string(),
                tolerance: 100,
                ..Default::default()
            },
        );
        let candidates = group.select_candidates(&Metadata::default(), false);
        assert_eq!(candidates[0].name(), "BE slow");
    }

    #[test]
    fn weighted_node_wins_after_history() {
        let a = MockProxy::new("node-a");
        a.set_delay(50);
        let b = MockProxy::new("node-b");
        b.set_delay(50);
        let group = group_with(
            vec![a as Arc<dyn Proxy>, b as Arc<dyn Proxy>],
            SmartOptions::default(),
        );
        let mut metadata = Metadata::default();
        metadata.host = SmolStr::from("www.example.com");
        // Seed node-b with a strong history for example.com.
        let members = group.member_proxy_list();
        for _ in 0..5 {
            group.record_connection(
                &metadata,
                &members[1],
                30,
                40,
                100_000,
                5_000_000,
                500.0,
                5000.0,
                Duration::from_secs(120),
                false,
            );
        }
        let candidates = group.select_candidates(&metadata, false);
        assert_eq!(candidates[0].name(), "node-b");
    }

    #[test]
    fn dial_batch_bounds_match_go() {
        assert_eq!(dial_batch_bounds(10, 0, false), (0, 1));
        assert_eq!(dial_batch_bounds(10, 2, false), (2, 3));
        assert_eq!(dial_batch_bounds(10, 3, false), (3, 8));
        assert_eq!(dial_batch_bounds(10, 4, false), (8, 10));
        assert_eq!(dial_batch_bounds(10, 5, false), (0, 0));
        assert_eq!(dial_batch_bounds(3, 2, true), (2, 3));
        assert_eq!(dial_batch_bounds(1, 0, false), (0, 1));
        assert_eq!(dial_batch_bounds(0, 0, false), (0, 0));
    }

    #[test]
    fn effective_target_wildcards() {
        assert_eq!(effective_target("www.example.com", None), "example.com");
        assert_eq!(effective_target("a.b.example.co.uk", None), "example.co.uk");
        assert_eq!(
            effective_target("", Some("1.2.3.4".parse().unwrap())),
            "1.2.3.4"
        );
    }
}
