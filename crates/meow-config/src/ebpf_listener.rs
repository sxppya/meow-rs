// Ported from liuran001/mihomo (GPL-3.0): listener/config/ebpf.go,
// listener/sing_ebpf/config.go, legacy_options.go, bypass_scope.go.
// Config semantics mirror the Go original; the data plane lives in
// meow-listener::ebpf. See docs/ebpf-port.md.

use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::raw::{RawEbpfLocal, RawEbpfShared, RawListener, StringOrList};

/// Which interception scopes an ebpf listener runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EbpfMode {
    Local,
    Shared,
    Hybrid,
}

/// How intercepted DNS (port 53) is treated per scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EbpfDnsMode {
    /// Rewrite to meow's DNS listener.
    Hijack,
    /// Follow the bypass policy (respect_policy / respect_bypass upstream,
    /// both collapse to this in the backend).
    RespectPolicy,
    Off,
}

/// Local-scope data plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EbpfLocalDataPlane {
    Cgroup,
    Tc,
}

/// Shared-scope data plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EbpfSharedDataPlane {
    PacketRewrite,
    SocketAssign,
}

/// Inclusive port range, merged and sorted like upstream `parsePortRanges`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfPortRange {
    pub start: u16,
    pub end: u16,
}

/// Inclusive UID range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfUidRange {
    pub start: u32,
    pub end: u32,
}

/// Resolved `local:` scope. Present in the typed config only when enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfLocalConfig {
    pub data_plane: EbpfLocalDataPlane,
    /// Absolute cgroup v2 path override (`local.cgroup-path`); `None`
    /// means the backend discovers the root / Android netd hierarchy.
    pub cgroup_path: Option<String>,
    pub dns_mode: EbpfDnsMode,
    pub ipv6: bool,
    pub bypass_private_address: bool,
    /// Rule-provider tags whose CIDRs bypass interception (top-level
    /// `bypass-rule-set` already merged in, deduped, order preserved).
    pub bypass_rule_set: Vec<String>,
    /// CIDRs carved back out of the bypass set (intercepted anyway).
    pub bypass_exclude: Vec<ipnet::IpNet>,
    pub include_uid: Vec<EbpfUidRange>,
    pub exclude_uid: Vec<EbpfUidRange>,
    pub include_android_user: Vec<i64>,
    pub include_package: Vec<String>,
    pub exclude_package: Vec<String>,
    pub bypass_port: Vec<EbpfPortRange>,
    pub state_capacity: u32,
}

/// Resolved `shared:` scope. Present only when enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfSharedConfig {
    pub data_plane: EbpfSharedDataPlane,
    pub dns_mode: EbpfDnsMode,
    pub interface: Vec<String>,
    pub allow_default_upstream: bool,
    pub ipv6: bool,
    pub bypass_private_address: bool,
    pub bypass_rule_set: Vec<String>,
    pub bypass_exclude: Vec<ipnet::IpNet>,
    pub include_source_cidr: Vec<ipnet::IpNet>,
    pub exclude_source_cidr: Vec<ipnet::IpNet>,
    pub include_mac_address: Vec<[u8; 6]>,
    pub exclude_mac_address: Vec<[u8; 6]>,
    pub bypass_port: Vec<EbpfPortRange>,
    pub state_capacity: u32,
}

/// Typed `type: ebpf` listener config (`ListenerSpec::Ebpf`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfListenerConfig {
    pub mode: EbpfMode,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    /// UDP session idle timeout, seconds. Upstream floor: values <= 0 mean
    /// 300, positive values below 5 are raised to 5.
    pub udp_timeout: u64,
    pub tc_priority: u16,
    pub fakeip_icmp_reply: bool,
    pub bypass_tun_direct: bool,
    pub local: Option<EbpfLocalConfig>,
    pub shared: Option<EbpfSharedConfig>,
}

impl EbpfListenerConfig {
    /// Every bypass rule-set tag either scope references (deduped).
    pub fn bypass_rule_set_tags(&self) -> Vec<String> {
        let mut tags: Vec<String> = Vec::new();
        for scope in [
            self.local.as_ref().map(|l| &l.bypass_rule_set),
            self.shared.as_ref().map(|s| &s.bypass_rule_set),
        ]
        .into_iter()
        .flatten()
        {
            for tag in scope {
                if !tags.contains(tag) {
                    tags.push(tag.clone());
                }
            }
        }
        tags
    }
}

const DEFAULT_TC_PRIORITY: u16 = 1;
const MAX_STATE_CAPACITY: u32 = 1 << 20;
const ANDROID_USER_RANGE: u64 = 100_000;

fn merge_enable_alias(
    scope: &str,
    enable: Option<bool>,
    enabled: Option<bool>,
) -> Result<Option<bool>, anyhow::Error> {
    match (enable, enabled) {
        (Some(a), Some(b)) if a != b => {
            anyhow::bail!("{scope}.enable and {scope}.enabled disagree")
        }
        (e, None) => Ok(e),
        (_, e) => Ok(e),
    }
}

fn normalize_mode(
    name: &str,
    mode: Option<&str>,
    local_enabled: Option<bool>,
    shared_enabled: Option<bool>,
) -> Result<(EbpfMode, bool, bool), anyhow::Error> {
    if local_enabled.is_some() || shared_enabled.is_some() {
        if mode.is_some_and(|m| !m.is_empty()) {
            anyhow::bail!(
                "listeners[{name}]: mode cannot be combined with local.enable or shared.enable"
            );
        }
        let local = local_enabled.unwrap_or(false);
        let shared = shared_enabled.unwrap_or(false);
        return match (local, shared) {
            (true, true) => Ok((EbpfMode::Hybrid, true, true)),
            (true, false) => Ok((EbpfMode::Local, true, false)),
            (false, true) => Ok((EbpfMode::Shared, false, true)),
            (false, false) => {
                anyhow::bail!("listeners[{name}]: local.enable or shared.enable must be true")
            }
        };
    }
    match mode.unwrap_or("") {
        "" | "local" => Ok((EbpfMode::Local, true, false)),
        "shared" => Ok((EbpfMode::Shared, false, true)),
        "hybrid" => Ok((EbpfMode::Hybrid, true, true)),
        other => anyhow::bail!("listeners[{name}]: unknown eBPF mode: {other}"),
    }
}

fn normalize_dns_mode(name: &str, scope: &str, mode: &str) -> Result<EbpfDnsMode, anyhow::Error> {
    match mode {
        "" | "hijack" => Ok(EbpfDnsMode::Hijack),
        "respect_policy" | "respect_bypass" => Ok(EbpfDnsMode::RespectPolicy),
        "off" => Ok(EbpfDnsMode::Off),
        other => {
            anyhow::bail!("listeners[{name}].{scope}.dns-mode: unknown eBPF dns_mode: {other}")
        }
    }
}

fn parse_uid_ranges(
    name: &str,
    field: &str,
    uids: &[u32],
    ranges: &[String],
) -> Result<Vec<EbpfUidRange>, anyhow::Error> {
    let mut out: Vec<EbpfUidRange> = uids
        .iter()
        .map(|&u| EbpfUidRange { start: u, end: u })
        .collect();
    for text in ranges {
        let parsed = match text.split_once(':') {
            None => text.parse::<u32>().map(|v| (v, v)).map_err(|_| ()),
            Some((a, b)) => match (a.parse::<u32>(), b.parse::<u32>()) {
                (Ok(a), Ok(b)) if a <= b => Ok((a, b)),
                _ => Err(()),
            },
        };
        match parsed {
            Ok((start, end)) => out.push(EbpfUidRange { start, end }),
            Err(_) => anyhow::bail!("listeners[{name}].local.{field}: invalid UID range: {text}"),
        }
    }
    Ok(out)
}

fn parse_port_ranges(
    name: &str,
    field: &str,
    ports: &[u16],
    ranges: &[String],
) -> Result<Vec<EbpfPortRange>, anyhow::Error> {
    let mut out: Vec<EbpfPortRange> = Vec::new();
    for &port in ports {
        if port == 0 {
            anyhow::bail!("listeners[{name}].{field} contains port 0");
        }
        out.push(EbpfPortRange {
            start: port,
            end: port,
        });
    }
    for value in ranges {
        let parsed =
            value
                .split_once(':')
                .and_then(|(a, b)| match (a.parse::<u16>(), b.parse::<u16>()) {
                    (Ok(a), Ok(b)) if a != 0 && a <= b => Some((a, b)),
                    _ => None,
                });
        match parsed {
            Some((start, end)) => out.push(EbpfPortRange { start, end }),
            None => anyhow::bail!("listeners[{name}].{field} invalid range: {value}"),
        }
    }
    out.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<EbpfPortRange> = Vec::new();
    for r in out {
        match merged.last_mut() {
            Some(last) if u32::from(r.start) <= u32::from(last.end) + 1 => {
                last.end = last.end.max(r.end);
            }
            _ => merged.push(r),
        }
    }
    Ok(merged)
}

fn parse_mac(name: &str, field: &str, text: &str) -> Result<[u8; 6], anyhow::Error> {
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
        anyhow::bail!("listeners[{name}].shared.{field}: invalid MAC address: {text}");
    }
    let mut mac = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(part, 16).map_err(|_| {
            anyhow::anyhow!("listeners[{name}].shared.{field}: invalid MAC address: {text}")
        })?;
    }
    Ok(mac)
}

fn parse_cidrs(
    name: &str,
    field: &str,
    values: &[String],
) -> Result<Vec<ipnet::IpNet>, anyhow::Error> {
    values
        .iter()
        .map(|v| {
            v.parse::<ipnet::IpNet>()
                .map_err(|_| anyhow::anyhow!("listeners[{name}].{field}: invalid CIDR: {v}"))
        })
        .collect()
}

fn merge_tags(top: &[String], scope: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tag in top.iter().chain(scope) {
        if !out.contains(tag) {
            out.push(tag.clone());
        }
    }
    out
}

fn legacy_ipv6_mode(
    name: &str,
    scope: &str,
    mode: &str,
    allow_auto: bool,
) -> Result<Option<bool>, anyhow::Error> {
    match mode {
        "off" => Ok(Some(false)),
        "always" => Ok(Some(true)),
        "auto" if allow_auto => {
            warn!(
                "listeners[{name}].{scope}.ipv6-mode: auto is no longer probed; \
                 IPv6 interception is enabled. Set {scope}.ipv6: false to turn it off"
            );
            Ok(Some(true))
        }
        other => anyhow::bail!("listeners[{name}]: unknown {scope}.ipv6-mode: {other}"),
    }
}

/// Build the typed ebpf config from a raw `listeners:` entry. Mirrors
/// upstream `NewInbound` option handling: enable aliases, mode/enable
/// exclusivity, legacy-key folding (only into unset new keys), disabled
/// scopes dropped wholesale, defaults (ipv6 on, bypass-private on,
/// dns hijack, tc-priority 1, udp-timeout 300 floor 5).
pub fn build_ebpf_listener_spec(raw_l: &RawListener) -> Result<EbpfListenerConfig, anyhow::Error> {
    let name = &raw_l.name;
    let mut local = raw_l.local.clone().unwrap_or_default();
    let mut shared = raw_l.shared.clone().unwrap_or_default();
    for (scope, extra) in [("local", &local.extra), ("shared", &shared.extra)] {
        for key in extra.keys() {
            warn!(
                "listeners[{name}].{scope}.{key}: unknown key on `type: ebpf`, ignored; \
                 remove it to suppress this warning"
            );
        }
    }
    if let Some(adv) = &shared.advanced {
        for key in adv.extra.keys() {
            warn!("listeners[{name}].shared.advanced.{key}: unknown key on `type: ebpf`, ignored");
        }
    }

    let local_enable = merge_enable_alias("local", local.enable, local.enabled)
        .map_err(|e| anyhow::anyhow!("listeners[{name}]: {e}"))?;
    let shared_enable = merge_enable_alias("shared", shared.enable, shared.enabled)
        .map_err(|e| anyhow::anyhow!("listeners[{name}]: {e}"))?;
    let (mode, local_enabled, shared_enabled) =
        normalize_mode(name, raw_l.mode.as_deref(), local_enable, shared_enable)?;

    // Disabled scopes may carry a complete template; upstream keeps only
    // the selector and never validates the rest.
    if !local_enabled {
        local = RawEbpfLocal::default();
    }
    if !shared_enabled {
        shared = RawEbpfShared::default();
    }

    // Legacy top-level keys fold into unset scope keys.
    let legacy_dns_mode = raw_l
        .dns_mode
        .as_ref()
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if !legacy_dns_mode.is_empty() {
        if local_enabled && local.dns_mode.is_none() {
            local.dns_mode = Some(legacy_dns_mode.clone());
        }
        if shared_enabled && shared.dns_mode.is_none() {
            shared.dns_mode = Some(legacy_dns_mode);
        }
    }
    if let Some(bypass_private) = raw_l.bypass_private_address {
        if local_enabled && local.bypass_private_address.is_none() {
            local.bypass_private_address = Some(bypass_private);
        }
        if shared_enabled && shared.bypass_private_address.is_none() {
            shared.bypass_private_address = Some(bypass_private);
        }
    }
    if local_enabled && local.ipv6.is_none() {
        if let Some(m) = local.ipv6_mode.as_deref().filter(|m| !m.is_empty()) {
            local.ipv6 = legacy_ipv6_mode(name, "local", m, true)?;
        }
    }
    if shared_enabled && shared.ipv6.is_none() {
        if let Some(m) = shared.ipv6_mode.as_deref().filter(|m| !m.is_empty()) {
            shared.ipv6 = legacy_ipv6_mode(name, "shared", m, false)?;
        }
    }
    for (scope, capacity) in [
        ("local", local.state_capacity),
        ("shared", shared.state_capacity),
    ] {
        if capacity.unwrap_or(0) > MAX_STATE_CAPACITY {
            anyhow::bail!("listeners[{name}].{scope}.state-capacity exceeds {MAX_STATE_CAPACITY}");
        }
    }
    let mut tc_priority = raw_l.tc_priority.unwrap_or(0);
    let mut shared_data_plane_raw = shared.data_plane.clone().unwrap_or_default();
    if let Some(adv) = &shared.advanced {
        if adv.tc_priority.unwrap_or(0) != 0 && tc_priority == 0 {
            tc_priority = adv.tc_priority.unwrap_or(0);
        }
        if shared_data_plane_raw.is_empty() {
            match adv.data_plane.as_deref().unwrap_or("") {
                "" => {}
                "packet_rewrite" | "packet-rewrite" | "rewrite" => {
                    shared_data_plane_raw = "packet_rewrite".into();
                }
                "socket_assign" | "socket-assign" | "assign" => {
                    shared_data_plane_raw = "socket_assign".into();
                }
                other => warn!(
                    "listeners[{name}].shared.advanced.data-plane {other:?} is not a known \
                     data plane and was ignored; use shared.data-plane: packet_rewrite \
                     or socket_assign"
                ),
            }
        }
        if adv.routing_mark.unwrap_or(0) != 0 || adv.routing_table.unwrap_or(0) != 0 {
            warn!(
                "listeners[{name}].shared.advanced.routing-mark and routing-table are \
                 ignored: the policy-routing mark and table are allocated automatically"
            );
        }
    }
    if raw_l.tcp_splice.unwrap_or(false) {
        warn!(
            "listeners[{name}].tcp-splice is ignored: the kernel TCP splice fast path \
             was removed with the unified TC data plane"
        );
    }
    if tc_priority == 0 {
        tc_priority = DEFAULT_TC_PRIORITY;
    }

    let fakeip_icmp_reply = match raw_l.fakeip_icmp.as_deref().unwrap_or("") {
        "" | "off" => false,
        "reply" => true,
        other => anyhow::bail!("listeners[{name}]: unknown fakeip-icmp: {other}"),
    };

    let network: Vec<String> = match &raw_l.network {
        None => Vec::new(),
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(v)) => v
            .iter()
            .map(|item| {
                item.as_str().map(str::to_string).ok_or_else(|| {
                    anyhow::anyhow!("listeners[{name}].network: entries must be strings")
                })
            })
            .collect::<Result<_, _>>()?,
        Some(_) => anyhow::bail!("listeners[{name}].network: must be a list like [tcp, udp]"),
    };
    for n in &network {
        if n != "tcp" && n != "udp" {
            warn!("listeners[{name}].network: unknown network {n:?}, ignored");
        }
    }
    let enable_tcp = network.is_empty() || network.iter().any(|n| n == "tcp");
    let enable_udp = network.is_empty() || network.iter().any(|n| n == "udp");

    let udp_timeout = match raw_l.udp_timeout {
        None | Some(0) => 300,
        Some(s) if s < 5 => 5,
        Some(s) => s,
    };

    let top_bypass = raw_l.bypass_rule_set.clone().unwrap_or_default();

    let local_cfg = if local_enabled {
        let data_plane = match local.data_plane.as_deref().unwrap_or("") {
            "" | "cgroup" => EbpfLocalDataPlane::Cgroup,
            "tc" => EbpfLocalDataPlane::Tc,
            other => anyhow::bail!("listeners[{name}]: unknown local.data-plane: {other}"),
        };
        let cgroup_path = match local.cgroup_path.as_deref().filter(|p| !p.is_empty()) {
            None => None,
            Some(p) => {
                if data_plane != EbpfLocalDataPlane::Cgroup {
                    anyhow::bail!(
                        "listeners[{name}].local.cgroup-path requires local.data-plane=cgroup"
                    );
                }
                if !p.starts_with('/') {
                    anyhow::bail!("listeners[{name}].local.cgroup-path must be absolute");
                }
                Some(p.to_string())
            }
        };
        let has_android = !local
            .include_android_user
            .as_deref()
            .unwrap_or(&[])
            .is_empty()
            || !local.include_package.as_deref().unwrap_or(&[]).is_empty()
            || !local.exclude_package.as_deref().unwrap_or(&[]).is_empty();
        if has_android && !cfg!(target_os = "android") {
            anyhow::bail!(
                "listeners[{name}]: include-android-user, include-package, and \
                 exclude-package are only supported on Android"
            );
        }
        for &user in local.include_android_user.as_deref().unwrap_or(&[]) {
            let max = (u64::from(u32::MAX) - 1 - (ANDROID_USER_RANGE - 1)) / ANDROID_USER_RANGE;
            if user < 0 || user as u64 > max {
                anyhow::bail!("listeners[{name}]: invalid include-android-user: {user}");
            }
        }
        Some(EbpfLocalConfig {
            data_plane,
            cgroup_path,
            dns_mode: normalize_dns_mode(name, "local", local.dns_mode.as_deref().unwrap_or(""))?,
            ipv6: local.ipv6.unwrap_or(true),
            bypass_private_address: local.bypass_private_address.unwrap_or(true),
            bypass_rule_set: merge_tags(
                &top_bypass,
                local.bypass_rule_set.as_deref().unwrap_or(&[]),
            ),
            bypass_exclude: parse_cidrs(
                name,
                "local.bypass-exclude",
                local.bypass_exclude.as_deref().unwrap_or(&[]),
            )?,
            include_uid: parse_uid_ranges(
                name,
                "include-uid-range",
                local.include_uid.as_deref().unwrap_or(&[]),
                local.include_uid_range.as_deref().unwrap_or(&[]),
            )?,
            exclude_uid: parse_uid_ranges(
                name,
                "exclude-uid-range",
                local.exclude_uid.as_deref().unwrap_or(&[]),
                local.exclude_uid_range.as_deref().unwrap_or(&[]),
            )?,
            include_android_user: local.include_android_user.clone().unwrap_or_default(),
            include_package: local.include_package.clone().unwrap_or_default(),
            exclude_package: local.exclude_package.clone().unwrap_or_default(),
            bypass_port: parse_port_ranges(
                name,
                "local.bypass-port",
                local.bypass_port.as_deref().unwrap_or(&[]),
                local.bypass_port_range.as_deref().unwrap_or(&[]),
            )?,
            state_capacity: local.state_capacity.unwrap_or(0),
        })
    } else {
        None
    };

    let shared_cfg = if shared_enabled {
        let data_plane = match shared_data_plane_raw.as_str() {
            "" | "packet_rewrite" => EbpfSharedDataPlane::PacketRewrite,
            "socket_assign" => EbpfSharedDataPlane::SocketAssign,
            other => anyhow::bail!("listeners[{name}]: unknown shared.data-plane: {other}"),
        };
        let raw_interfaces: Vec<String> = match &shared.interface {
            None => Vec::new(),
            Some(StringOrList::Single(s)) => vec![s.clone()],
            Some(StringOrList::List(v)) => v.clone(),
        };
        if raw_interfaces.is_empty() {
            anyhow::bail!("listeners[{name}].shared.interface must not be empty");
        }
        let mut interface: Vec<String> = Vec::new();
        for iface in &raw_interfaces {
            let iface = iface.trim();
            if iface.is_empty() {
                anyhow::bail!(
                    "listeners[{name}].shared.interface contains an empty interface name"
                );
            }
            if iface == "lo" {
                anyhow::bail!("listeners[{name}].shared.interface must not contain lo");
            }
            if !interface.iter().any(|i| i == iface) {
                interface.push(iface.to_string());
            }
        }
        Some(EbpfSharedConfig {
            data_plane,
            dns_mode: normalize_dns_mode(name, "shared", shared.dns_mode.as_deref().unwrap_or(""))?,
            interface,
            allow_default_upstream: shared.allow_default_upstream.unwrap_or(false),
            ipv6: shared.ipv6.unwrap_or(true),
            bypass_private_address: shared.bypass_private_address.unwrap_or(true),
            bypass_rule_set: merge_tags(
                &top_bypass,
                shared.bypass_rule_set.as_deref().unwrap_or(&[]),
            ),
            bypass_exclude: parse_cidrs(
                name,
                "shared.bypass-exclude",
                shared.bypass_exclude.as_deref().unwrap_or(&[]),
            )?,
            include_source_cidr: parse_cidrs(
                name,
                "shared.include-source-cidr",
                shared.include_source_cidr.as_deref().unwrap_or(&[]),
            )?,
            exclude_source_cidr: parse_cidrs(
                name,
                "shared.exclude-source-cidr",
                shared.exclude_source_cidr.as_deref().unwrap_or(&[]),
            )?,
            include_mac_address: shared
                .include_mac_address
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|m| parse_mac(name, "include-mac-address", m))
                .collect::<Result<_, _>>()?,
            exclude_mac_address: shared
                .exclude_mac_address
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|m| parse_mac(name, "exclude-mac-address", m))
                .collect::<Result<_, _>>()?,
            bypass_port: parse_port_ranges(
                name,
                "shared.bypass-port",
                shared.bypass_port.as_deref().unwrap_or(&[]),
                shared.bypass_port_range.as_deref().unwrap_or(&[]),
            )?,
            state_capacity: shared.state_capacity.unwrap_or(0),
        })
    } else {
        None
    };

    if fakeip_icmp_reply {
        let has_local_tc = local_cfg
            .as_ref()
            .is_some_and(|l| l.data_plane == EbpfLocalDataPlane::Tc);
        if !has_local_tc && shared_cfg.is_none() {
            anyhow::bail!(
                "listeners[{name}]: fakeip-icmp=reply is not supported with \
                 local.data-plane=cgroup and no shared interception enabled: cgroup's \
                 connect()/sendmsg() hooks cannot see or answer ICMP; switch to \
                 local.data-plane=tc, or enable shared interception"
            );
        }
    }

    Ok(EbpfListenerConfig {
        mode,
        enable_tcp,
        enable_udp,
        udp_timeout,
        tc_priority,
        fakeip_icmp_reply,
        bypass_tun_direct: raw_l.bypass_tun_direct.unwrap_or(true),
        local: local_cfg,
        shared: shared_cfg,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(json: &str) -> RawListener {
        serde_json::from_str(json).expect("raw listener parses")
    }

    #[test]
    fn user_shaped_hybrid_config() {
        let cfg = build_ebpf_listener_spec(&raw(
            r#"{"name":"ebpf-in","type":"ebpf","network":["tcp","udp"],"udp-timeout":300,
                "bypass-rule-set":["cnip"],
                "local":{"enable":true,"data-plane":"cgroup","dns-mode":"hijack","ipv6":true,
                         "bypass-private-address":true,"bypass-port":[]},
                "shared":{"enable":true,"interface":["wlan2"],"allow-default-upstream":false,
                          "bypass-rule-set":[],"dns-mode":"hijack","ipv6":true,
                          "bypass-private-address":true,"include-source-cidr":[],
                          "exclude-source-cidr":[],"include-mac-address":[],
                          "exclude-mac-address":[],"bypass-port":[]}}"#,
        ))
        .unwrap();
        assert_eq!(cfg.mode, EbpfMode::Hybrid);
        assert!(cfg.enable_tcp && cfg.enable_udp);
        assert_eq!(cfg.udp_timeout, 300);
        assert_eq!(cfg.tc_priority, 1);
        let local = cfg.local.as_ref().unwrap();
        assert_eq!(local.bypass_rule_set, ["cnip"]);
        let shared = cfg.shared.as_ref().unwrap();
        assert_eq!(shared.interface, ["wlan2"]);
        assert_eq!(shared.bypass_rule_set, ["cnip"]);
        assert_eq!(cfg.bypass_rule_set_tags(), ["cnip"]);
    }

    #[test]
    fn defaults_local_only() {
        let cfg = build_ebpf_listener_spec(&raw(r#"{"name":"e","type":"ebpf"}"#)).unwrap();
        assert_eq!(cfg.mode, EbpfMode::Local);
        assert!(cfg.shared.is_none());
        let local = cfg.local.unwrap();
        assert_eq!(local.data_plane, EbpfLocalDataPlane::Cgroup);
        assert_eq!(local.dns_mode, EbpfDnsMode::Hijack);
        assert!(local.ipv6 && local.bypass_private_address);
        assert_eq!(cfg.udp_timeout, 300);
    }

    #[test]
    fn mode_and_enable_conflict() {
        let err = build_ebpf_listener_spec(&raw(
            r#"{"name":"e","type":"ebpf","mode":"local","local":{"enable":true}}"#,
        ))
        .unwrap_err();
        assert!(err.to_string().contains("mode cannot be combined"), "{err}");
    }

    #[test]
    fn enable_alias_disagreement() {
        let err = build_ebpf_listener_spec(&raw(
            r#"{"name":"e","type":"ebpf","local":{"enable":true,"enabled":false}}"#,
        ))
        .unwrap_err();
        assert!(err.to_string().contains("disagree"), "{err}");
    }

    #[test]
    fn shared_requires_interface_and_rejects_lo() {
        let err = build_ebpf_listener_spec(&raw(
            r#"{"name":"e","type":"ebpf","shared":{"enable":true}}"#,
        ))
        .unwrap_err();
        assert!(
            err.to_string().contains("interface must not be empty"),
            "{err}"
        );
        let err = build_ebpf_listener_spec(&raw(
            r#"{"name":"e","type":"ebpf","shared":{"enable":true,"interface":["lo"]}}"#,
        ))
        .unwrap_err();
        assert!(err.to_string().contains("must not contain lo"), "{err}");
    }

    #[test]
    fn port_ranges_merge_and_validate() {
        let cfg = build_ebpf_listener_spec(&raw(
            r#"{"name":"e","type":"ebpf","local":{"bypass-port":[22,53],
                "bypass-port-range":["8000:8010","8011:8020"]}}"#,
        ))
        .unwrap();
        assert_eq!(
            cfg.local.unwrap().bypass_port,
            [
                EbpfPortRange { start: 22, end: 22 },
                EbpfPortRange { start: 53, end: 53 },
                EbpfPortRange {
                    start: 8000,
                    end: 8020
                },
            ]
        );
        assert!(build_ebpf_listener_spec(&raw(
            r#"{"name":"e","type":"ebpf","local":{"bypass-port":[0]}}"#
        ))
        .is_err());
    }

    #[test]
    fn legacy_keys_fold_only_into_unset() {
        let cfg = build_ebpf_listener_spec(&raw(
            r#"{"name":"e","type":"ebpf","dns-mode":"off","bypass-private-address":false,
                "local":{"dns-mode":"respect_policy"}}"#,
        ))
        .unwrap();
        let local = cfg.local.unwrap();
        assert_eq!(local.dns_mode, EbpfDnsMode::RespectPolicy);
        assert!(!local.bypass_private_address);
    }

    #[test]
    fn udp_timeout_floor() {
        let cfg = build_ebpf_listener_spec(&raw(r#"{"name":"e","type":"ebpf","udp-timeout":1}"#))
            .unwrap();
        assert_eq!(cfg.udp_timeout, 5);
    }
}
