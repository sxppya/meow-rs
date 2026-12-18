//! eBPF inbound (`listeners: - type: ebpf`), ported from
//! liuran001/mihomo's sing-box-derived implementation (GPL-3.0; see
//! `assets/ebpf/README.md` for provenance). The BPF objects are
//! vendored precompiled; this module is the Rust userspace.
//!
//! Data planes implemented:
//! - **local cgroup** (`local.data-plane: cgroup`): connect/sendmsg/
//!   recvmsg hooks rewrite destinations to a token prefix + internal
//!   listener port; originals are recovered from BPF maps.
//! - **shared packet-rewrite** (`shared.data-plane: packet_rewrite`):
//!   TC classifier ingress/egress on the configured interfaces, same
//!   token mechanism, flow tables swept by a janitor.
//! - **FakeIP ICMP reply** on the shared interfaces when
//!   `fakeip-icmp: reply`.
//!
//! Android 15+ netd placeholder takeover *is* ported (`netd.rs`):
//! when multi-program attach is refused and the hook's sole owner
//! is a provable pass-through placeholder, it is replaced for the
//! listener's lifetime and handed back on stop. Any other owner is
//! kept and startup fails naming it.
//!
//! Not ported (selecting them is a start error, never a silent
//! downgrade): local TC data plane, shared socket-assign, Android
//! package-name UID resolution (`include-package`/
//! `exclude-package` — upstream resolves them through the host
//! app's PackageManager over JNI, which a standalone Rust binary
//! does not have; use `include-uid`/`exclude-uid` or
//! `include-android-user`), interface-change monitoring (host
//! addresses, default-upstream and routes are snapshotted at
//! start), multi-instance cgroup slots, and the coarse-time cgroup
//! object variant.
//!
//! **Self-bypass:** the internal listeners and DNS relay sockets
//! register their socket cookies in `cgroup_socket_bypass`, and —
//! since the dialer hook landed — so does every outbound socket meow
//! opens through `meow_common`'s dialer (`connect_tcp` /
//! `connect_tcp_host` / `bind_udp` / `bind_udp_for_peer`: proxy
//! adapters, DIRECT, DNS upstreams incl. DoH/DoT/DoQ, provider and
//! geodata fetches, health checks, NTP). Starting the local scope
//! registers a hook with the process-wide registry
//! (`meow_common::register_self_bypass_hook`, GPL-3.0 port of
//! upstream's dialer socket-protect registry) before the cgroup
//! programs attach; stopping the listener unregisters it. Hook
//! failure fails the dial closed rather than letting an unregistered
//! socket loop through the cgroup hooks. Entries are deleted by the
//! `sock_release` program when it attaches, otherwise they age out
//! of the LRU bypass map (upstream's `lru_fallback`).
//!
//! Residual gaps (see `docs/ebpf-port.md`): sockets created outside
//! the dialer — libc `getaddrinfo` when no host-resolver hook is
//! installed (`dns.enable: false` on desktop), the vendored anytls
//! server's direct target dials, external SIP003 plugin processes —
//! and UDP listener reply sockets bound before this listener starts.
//! `local.exclude-uid` for the meow process UID remains available as
//! a belt-and-braces exclusion.
//!
//! DNS: when a scope's `dns-mode` is not `off`, intercepted port-53
//! flows are relayed to `EbpfStartConfig::dns_listen` (meow's DNS
//! listener). `dns_listen: None` with hijack enabled is a start error
//! rather than a silent fallthrough to rule routing, which could loop
//! DNS through a proxy. Set `dns-mode: off` to route DNS by rules.
//!
//! Everything BPF-touching fails with a readable error (missing
//! CAP_BPF/CAP_NET_ADMIN, old kernel, seccomp) — never a panic. The
//! runtime paths are **not yet device-verified**; unit tests cover the
//! ABI, ELF patching, policy compilation and token selection.

mod abi;
mod elf_patch;
mod objects;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod backend;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod listener;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod netd;

use std::net::SocketAddr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use meow_config::ebpf_listener::{
    EbpfDnsMode, EbpfListenerConfig, EbpfLocalDataPlane, EbpfSharedDataPlane,
};

/// Inputs the app layer resolves before starting the listener:
/// bypass rule-set contents (already fetched/compiled to prefixes),
/// FakeIP ranges, and the DNS listener address for hijack.
pub struct EbpfStartConfig {
    pub name: String,
    pub config: EbpfListenerConfig,
    pub bypass_prefixes_local: Vec<IpNet>,
    pub bypass_prefixes_shared: Vec<IpNet>,
    pub fakeip_v4: Option<Ipv4Net>,
    pub fakeip_v6: Option<Ipv6Net>,
    pub dns_listen: Option<SocketAddr>,
}

/// A running eBPF listener. Dropping it detaches the BPF programs,
/// closes the maps and internal sockets, restores `route_localnet`,
/// and removes the token-prefix local routes it installed.
pub struct EbpfHandle {
    name: String,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    inner: Option<Running>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
struct Running {
    tasks: Vec<tokio::task::JoinHandle<()>>,
    // Outbound self-bypass hook registration; dropping it unregisters
    // from the dialer registry. Declared before the backends so the
    // hook is removed before the bypass map closes.
    #[allow(dead_code)]
    self_bypass_guard: Option<meow_common::SelfBypassHookGuard>,
    // Keep-alive only; order matters on drop: tasks aborted first (in
    // EbpfHandle::drop), then backends detach, then routes are removed.
    #[allow(dead_code)]
    local: Option<std::sync::Arc<backend::CgroupBackend>>,
    #[allow(dead_code)]
    shared: Option<std::sync::Arc<backend::SharedBackend>>,
    #[allow(dead_code)]
    fakeip_icmp: Option<backend::FakeipIcmpBackend>,
    _routes: backend::LocalRoutes,
}

impl Drop for EbpfHandle {
    fn drop(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(running) = &self.inner {
            for task in &running.tasks {
                task.abort();
            }
            tracing::info!("ebpf listener {} stopped", self.name);
        }
    }
}

impl std::fmt::Debug for EbpfHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EbpfHandle")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Validate the parts of the config this port cannot honour, on every
/// platform, before any socket or BPF work.
fn validate(cfg: &EbpfStartConfig) -> Result<(), String> {
    let config = &cfg.config;
    if !config.enable_tcp && !config.enable_udp {
        return Err(format!(
            "ebpf listener {}: network enables neither tcp nor udp",
            cfg.name
        ));
    }
    if config.local.is_none() && config.shared.is_none() {
        return Err(format!(
            "ebpf listener {}: neither local nor shared scope is enabled",
            cfg.name
        ));
    }
    if let Some(local) = &config.local {
        if local.data_plane == EbpfLocalDataPlane::Tc {
            return Err(format!(
                "ebpf listener {}: local.data-plane=tc is not ported yet \
                 (only the cgroup data plane is implemented); \
                 set local.data-plane: cgroup",
                cfg.name
            ));
        }
        if !local.include_package.is_empty() || !local.exclude_package.is_empty() {
            return Err(format!(
                "ebpf listener {}: include-package/exclude-package cannot be resolved \
                 by a standalone binary (upstream asks the host Android app's \
                 PackageManager over JNI); resolve the package UID yourself \
                 (e.g. `cmd package list packages -U <pkg>` on device) and use \
                 include-uid/exclude-uid, or include-android-user",
                cfg.name
            ));
        }
    }
    if let Some(shared) = &config.shared {
        if shared.data_plane == EbpfSharedDataPlane::SocketAssign {
            return Err(format!(
                "ebpf listener {}: shared.data-plane=socket_assign is not ported yet \
                 (only packet_rewrite is implemented); \
                 set shared.data-plane: packet_rewrite",
                cfg.name
            ));
        }
        if shared.interface.is_empty() {
            return Err(format!(
                "ebpf listener {}: shared.interface must not be empty",
                cfg.name
            ));
        }
    }
    let dns_hijack = [
        &config.local.as_ref().map(|l| l.dns_mode),
        &config.shared.as_ref().map(|s| s.dns_mode),
    ]
    .into_iter()
    .flatten()
    .any(|mode| *mode != EbpfDnsMode::Off);
    if dns_hijack && cfg.dns_listen.is_none() {
        return Err(format!(
            "ebpf listener {}: dns-mode hijack/respect_policy needs meow's DNS \
             listener address, but none was provided (dns.listen unset?); \
             enable the DNS listener or set dns-mode: off",
            cfg.name
        ));
    }
    if config.fakeip_icmp_reply && cfg.fakeip_v4.is_none() && cfg.fakeip_v6.is_none() {
        return Err(format!(
            "ebpf listener {}: fakeip-icmp=reply but no FakeIP range is configured",
            cfg.name
        ));
    }
    Ok(())
}

/// Android multi-user UID space: user * 100000 ..= +99999
/// (upstream `androidUserRange` / sing-tun `BuildAndroidRules`).
/// Config validation bounds the user id; saturation here is only
/// belt-and-braces.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn android_user_uid_range(user: i64) -> meow_config::ebpf_listener::EbpfUidRange {
    let start = (user.max(0) as u64).saturating_mul(100_000);
    meow_config::ebpf_listener::EbpfUidRange {
        start: start.min(u64::from(u32::MAX)) as u32,
        end: (start + 99_999).min(u64::from(u32::MAX)) as u32,
    }
}

fn prefixes_overlap(a: IpNet, b: IpNet) -> bool {
    match (a, b) {
        (IpNet::V4(a), IpNet::V4(b)) => a.contains(&b.network()) || b.contains(&a.network()),
        (IpNet::V6(a), IpNet::V6(b)) => a.contains(&b.network()) || b.contains(&a.network()),
        _ => false,
    }
}

/// Token (redirect) prefix candidates, upstream order.
const TOKEN_V4_CANDIDATES: &[&str] = &["127.128.0.0/9", "127.64.0.0/10"];
const TOKEN_V6_CANDIDATES: &[&str] = &["fd53:696e:672d:626f::/64", "fd53:696e:672d:6270::/64"];

/// Pick the first candidate that overlaps nothing in `excluded`
/// (FakeIP ranges, host addresses). Upstream additionally checks the
/// routing table for conflicts; we check FakeIP + interface addresses
/// and rely on the local-route install to surface the rest.
fn select_token_prefix<T: Copy>(
    candidates: &[T],
    excluded: &[IpNet],
    as_net: impl Fn(T) -> IpNet,
) -> Option<T> {
    candidates.iter().copied().find(|candidate| {
        !excluded
            .iter()
            .any(|e| prefixes_overlap(as_net(*candidate), *e))
    })
}

fn token_v4(excluded: &[IpNet]) -> Result<Ipv4Net, String> {
    let candidates: Vec<Ipv4Net> = TOKEN_V4_CANDIDATES
        .iter()
        .filter_map(|text| text.parse().ok())
        .collect();
    select_token_prefix(&candidates, excluded, IpNet::V4).ok_or_else(|| {
        "ebpf: every IPv4 token prefix (127.128.0.0/9, 127.64.0.0/10) conflicts \
         with the FakeIP range or a host address"
            .to_string()
    })
}

fn token_v6(excluded: &[IpNet]) -> Result<Ipv6Net, String> {
    let candidates: Vec<Ipv6Net> = TOKEN_V6_CANDIDATES
        .iter()
        .filter_map(|text| text.parse().ok())
        .collect();
    select_token_prefix(&candidates, excluded, IpNet::V6).ok_or_else(|| {
        "ebpf: every IPv6 token prefix (fd53:696e:672d:626f::/64, \
         fd53:696e:672d:6270::/64) conflicts with the FakeIP range or a host address"
            .to_string()
    })
}

/// Start the eBPF listener. See the module docs for the self-bypass
/// gap and DNS contract.
pub async fn start_ebpf_listener(
    tunnel: meow_tunnel::Tunnel,
    cfg: EbpfStartConfig,
    route_override: Option<meow_common::InboundRouteOverride>,
) -> Result<EbpfHandle, String> {
    validate(&cfg)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        start_linux(tunnel, cfg, route_override).await
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (tunnel, route_override);
        Err(format!(
            "ebpf listener {}: eBPF inbound is only supported on Linux/Android",
            cfg.name
        ))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn start_linux(
    tunnel: meow_tunnel::Tunnel,
    cfg: EbpfStartConfig,
    route_override: Option<meow_common::InboundRouteOverride>,
) -> Result<EbpfHandle, String> {
    use std::sync::Arc;
    use std::time::Duration;

    let config = &cfg.config;
    let host_addrs = backend::host_addresses();
    let mut excluded: Vec<IpNet> = Vec::new();
    if let Some(fakeip) = cfg.fakeip_v4 {
        excluded.push(IpNet::V4(fakeip));
    }
    if let Some(fakeip) = cfg.fakeip_v6 {
        excluded.push(IpNet::V6(fakeip));
    }
    for addr in &host_addrs {
        excluded.push(IpNet::from(*addr));
    }
    let token_v4 = token_v4(&excluded)?;
    let local_ipv6 = config.local.as_ref().is_some_and(|l| l.ipv6);
    let shared_ipv6 = config.shared.as_ref().is_some_and(|s| s.ipv6);
    let token_v6 = if local_ipv6 || shared_ipv6 {
        Some(token_v6(&excluded)?)
    } else {
        None
    };

    // Token prefixes must route locally before any program rewrites
    // toward them.
    let mut route_prefixes = vec![IpNet::V4(token_v4)];
    if let Some(token_v6) = token_v6 {
        route_prefixes.push(IpNet::V6(token_v6));
    }
    let routes = backend::LocalRoutes::install(&route_prefixes);

    let route_override = route_override.map(Arc::new);
    let active_flows: listener::ActiveFlows = Arc::new(std::sync::Mutex::new(Default::default()));
    let mut tasks = Vec::new();

    // Local scope first: its backend doubles as the self-bypass
    // registrar for shared-scope relay sockets.
    let mut local_backend: Option<Arc<backend::CgroupBackend>> = None;
    let mut self_bypass_guard: Option<meow_common::SelfBypassHookGuard> = None;
    if let Some(local) = &config.local {
        // Register the outbound self-bypass hook BEFORE the cgroup
        // programs attach (upstream's prepare-then-attach order):
        // dials in the startup window queue their cookies in the
        // registration and flush into the bypass map on activation,
        // so no outbound socket is ever captured unregistered. On any
        // start failure below, the guard drops and unregisters.
        let registration = Arc::new(backend::SelfBypassRegistration::new());
        self_bypass_guard = Some(meow_common::register_self_bypass_hook(
            Arc::clone(&registration) as Arc<dyn meow_common::SelfBypassHook>
        ));
        let sockets =
            listener::InternalSockets::bind(config.enable_tcp, config.enable_udp, local.ipv6)?;
        let mut include_uid = local.include_uid.clone();
        include_uid.extend(
            local
                .include_android_user
                .iter()
                .map(|user| android_user_uid_range(*user)),
        );
        let backend = Arc::new(backend::CgroupBackend::start(&backend::CgroupParams {
            config: local,
            enable_tcp: config.enable_tcp,
            enable_udp: config.enable_udp,
            udp_timeout: config.udp_timeout,
            listener_port: sockets.port,
            token_v4,
            token_v6: if local.ipv6 { token_v6 } else { None },
            bypass_prefixes: &cfg.bypass_prefixes_local,
            fakeip_v4: cfg.fakeip_v4,
            fakeip_v6: cfg.fakeip_v6,
            host_addrs: &host_addrs,
            include_uid,
        })?);
        sockets.register_self_bypass(&backend);
        registration.activate(backend.socket_bypass_map());
        tracing::info!(
            "ebpf listener {}: outbound self-bypass hook registered \
             (cleanup={})",
            cfg.name,
            if backend.sock_release_attached {
                "sock_release"
            } else {
                "lru_fallback"
            }
        );
        let ctx = Arc::new(listener::ListenerCtx {
            tunnel: tunnel.clone(),
            name: cfg.name.clone(),
            route_override: route_override.clone(),
            dns_mode: local.dns_mode,
            dns_listen: cfg.dns_listen,
            udp_timeout: Duration::from_secs(config.udp_timeout),
            scope: listener::Scope::Local(Arc::clone(&backend)),
            local_backend: Some(Arc::clone(&backend)),
            active_flows: Arc::clone(&active_flows),
        });
        tasks.extend(sockets.spawn(&ctx));
        local_backend = Some(backend);
    }

    let mut shared_backend: Option<Arc<backend::SharedBackend>> = None;
    let mut fakeip_icmp = None;
    if let Some(shared) = &config.shared {
        let sockets =
            listener::InternalSockets::bind(config.enable_tcp, config.enable_udp, shared.ipv6)?;
        let backend = Arc::new(backend::SharedBackend::start(&backend::SharedParams {
            config: shared,
            enable_tcp: config.enable_tcp,
            enable_udp: config.enable_udp,
            udp_timeout: config.udp_timeout,
            tc_priority: config.tc_priority,
            listener_port: sockets.port,
            token_v4,
            token_v6: if shared.ipv6 { token_v6 } else { None },
            bypass_prefixes: &cfg.bypass_prefixes_shared,
            fakeip_v4: cfg.fakeip_v4,
            fakeip_v6: cfg.fakeip_v6,
            host_addrs: &host_addrs,
        })?);
        if let Some(local) = &local_backend {
            sockets.register_self_bypass(local);
        }
        if config.fakeip_icmp_reply {
            fakeip_icmp = Some(backend::FakeipIcmpBackend::start_shared(
                &backend.interfaces,
                config.tc_priority,
                shared.ipv6,
                cfg.fakeip_v4,
                cfg.fakeip_v6,
            )?);
        }
        let ctx = Arc::new(listener::ListenerCtx {
            tunnel,
            name: cfg.name.clone(),
            route_override,
            dns_mode: shared.dns_mode,
            dns_listen: cfg.dns_listen,
            udp_timeout: Duration::from_secs(config.udp_timeout),
            scope: listener::Scope::Shared(Arc::clone(&backend)),
            local_backend: local_backend.clone(),
            active_flows: Arc::clone(&active_flows),
        });
        let listener_port = sockets.port;
        tasks.extend(sockets.spawn(&ctx));
        // Janitor idle bound: upstream sweeps flows idle > 5 min;
        // honour a longer configured UDP timeout.
        let max_idle = Duration::from_secs(config.udp_timeout.max(300));
        tasks.push(tokio::spawn(listener::shared_janitor(
            Arc::clone(&backend),
            Arc::clone(&active_flows),
            listener_port,
            max_idle,
        )));
        shared_backend = Some(backend);
    }

    tracing::info!(
        "ebpf listener {} started (mode={:?} token_v4={} token_v6={})",
        cfg.name,
        config.mode,
        token_v4,
        token_v6.map_or_else(|| "off".to_string(), |net| net.to_string())
    );
    Ok(EbpfHandle {
        name: cfg.name.clone(),
        inner: Some(Running {
            tasks,
            self_bypass_guard,
            local: local_backend,
            shared: shared_backend,
            fakeip_icmp,
            _routes: routes,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use meow_config::ebpf_listener::*;

    fn base_config() -> EbpfListenerConfig {
        EbpfListenerConfig {
            mode: EbpfMode::Local,
            enable_tcp: true,
            enable_udp: true,
            udp_timeout: 300,
            tc_priority: 1,
            fakeip_icmp_reply: false,
            bypass_tun_direct: true,
            local: Some(EbpfLocalConfig {
                data_plane: EbpfLocalDataPlane::Cgroup,
                cgroup_path: None,
                dns_mode: EbpfDnsMode::Hijack,
                ipv6: true,
                bypass_private_address: true,
                bypass_rule_set: vec![],
                bypass_exclude: vec![],
                include_uid: vec![],
                exclude_uid: vec![],
                include_android_user: vec![],
                include_package: vec![],
                exclude_package: vec![],
                bypass_port: vec![],
                state_capacity: 0,
            }),
            shared: None,
        }
    }

    fn start_cfg(config: EbpfListenerConfig) -> EbpfStartConfig {
        EbpfStartConfig {
            name: "ebpf-in".into(),
            config,
            bypass_prefixes_local: vec![],
            bypass_prefixes_shared: vec![],
            fakeip_v4: None,
            fakeip_v6: None,
            dns_listen: Some("127.0.0.1:1053".parse().unwrap()),
        }
    }

    #[test]
    fn validate_rejects_unported_data_planes() {
        let mut config = base_config();
        config.local.as_mut().unwrap().data_plane = EbpfLocalDataPlane::Tc;
        let err = validate(&start_cfg(config)).unwrap_err();
        assert!(err.contains("not ported"), "{err}");

        let mut config = base_config();
        config.local = None;
        config.mode = EbpfMode::Shared;
        config.shared = Some(EbpfSharedConfig {
            data_plane: EbpfSharedDataPlane::SocketAssign,
            dns_mode: EbpfDnsMode::Hijack,
            interface: vec!["wlan2".into()],
            allow_default_upstream: false,
            ipv6: true,
            bypass_private_address: true,
            bypass_rule_set: vec![],
            bypass_exclude: vec![],
            include_source_cidr: vec![],
            exclude_source_cidr: vec![],
            include_mac_address: vec![],
            exclude_mac_address: vec![],
            bypass_port: vec![],
            state_capacity: 0,
        });
        let err = validate(&start_cfg(config)).unwrap_err();
        assert!(err.contains("socket_assign"), "{err}");
    }

    #[test]
    fn validate_dns_hijack_needs_dns_listen() {
        let mut cfg = start_cfg(base_config());
        cfg.dns_listen = None;
        assert!(validate(&cfg).is_err());
        cfg.config.local.as_mut().unwrap().dns_mode = EbpfDnsMode::Off;
        assert!(validate(&cfg).is_ok());
    }

    #[test]
    fn android_user_uid_expansion() {
        let range = android_user_uid_range(0);
        assert_eq!((range.start, range.end), (0, 99_999));
        let range = android_user_uid_range(10);
        assert_eq!((range.start, range.end), (1_000_000, 1_099_999));
    }

    #[test]
    fn token_prefix_selection_avoids_fakeip() {
        // Default: first candidates.
        assert_eq!(token_v4(&[]).unwrap().to_string(), "127.128.0.0/9");
        assert_eq!(
            token_v6(&[]).unwrap().to_string(),
            "fd53:696e:672d:626f::/64"
        );
        // FakeIP inside the first v4 candidate → fall to the second.
        let excluded = vec!["127.128.0.0/10".parse::<IpNet>().unwrap()];
        assert_eq!(token_v4(&excluded).unwrap().to_string(), "127.64.0.0/10");
        // Both blocked → error, not a silent overlap.
        let excluded = vec!["127.0.0.0/8".parse::<IpNet>().unwrap()];
        assert!(token_v4(&excluded).is_err());
        // Host address inside the first v6 candidate → second.
        let excluded = vec!["fd53:696e:672d:626f::1/128".parse::<IpNet>().unwrap()];
        assert_eq!(
            token_v6(&excluded).unwrap().to_string(),
            "fd53:696e:672d:6270::/64"
        );
    }
}
