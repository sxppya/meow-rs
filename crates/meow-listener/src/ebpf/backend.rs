//! Linux/Android data-plane backends: aya object loading, raw map
//! access, cgroup/shared/fakeip-icmp program attach, and the host
//! plumbing (local token routes, `route_localnet`, memlock) around
//! them. Every failure is a readable `String` error — the BPF syscall
//! may be seccomp-blocked or the process may lack CAP_BPF/CAP_NET_ADMIN,
//! and none of that may panic.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::sync::{Arc, Mutex};

use aya::maps::{Map, MapData};
use aya::programs::tc::{NlOptions, TcAttachOptions};
use aya::programs::{tc, CgroupSock, CgroupSockAddr, SchedClassifier, TcAttachType};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use meow_config::ebpf_listener::{EbpfLocalConfig, EbpfSharedConfig};
use tracing::{info, warn};

use super::abi::*;
use super::elf_patch::{prepare_object, MapSpec};
use super::netd;
use super::objects;

/// Turn a BPF-load/attach failure into an actionable message. The
/// original error is always included; the hint names the usual causes
/// for the errno shapes aya surfaces.
pub(crate) fn explain_bpf_error(what: &str, err: &dyn std::fmt::Display) -> String {
    let text = err.to_string();
    let hint = if text.contains("failed to create map")
        || text.contains("Operation not permitted")
        || text.contains("Permission denied")
        || text.contains("os error 1)")
        || text.contains("os error 13)")
    {
        " — eBPF needs root or CAP_BPF+CAP_NET_ADMIN (CAP_SYS_ADMIN on older kernels); \
         also check kernel.unprivileged_bpf_disabled, SELinux/seccomp policy, and \
         (Android) whether the cgroup hierarchy is writable"
    } else if text.contains("Function not implemented") || text.contains("os error 38)") {
        " — the kernel lacks BPF syscall / cgroup BPF support (CONFIG_BPF_SYSCALL, \
         CONFIG_CGROUP_BPF) or the syscall is seccomp-blocked"
    } else if text.contains("Invalid argument") || text.contains("os error 22)") {
        " — the kernel rejected the program/map (too old for the hook or map type, \
         or a verifier rejection; cgroup sock_release needs >= 5.7-era kernels, \
         LPM trie >= 4.20, ringbuf >= 5.8)"
    } else if text.contains("Cannot allocate memory") || text.contains("os error 12)") {
        " — map allocation hit the memlock limit; raise RLIMIT_MEMLOCK or run as root"
    } else {
        ""
    };
    format!("{what}: {text}{hint}")
}

fn raise_memlock_limit() {
    // Best effort: modern kernels charge BPF memory to the cgroup, but
    // older ones enforce RLIMIT_MEMLOCK per map. Failure is not fatal —
    // map creation reports the real error if it matters.
    let limit = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: plain rlimit struct, valid resource constant.
    unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit);
    }
}

/// One BPF map accessed through the raw `bpf(2)` syscall. aya's typed
/// maps would force `Pod` impls and `&mut` for writes; the listener
/// tasks share maps across threads and only ever move byte strings, so
/// a thin syscall wrapper over the aya-owned fd is simpler and keeps
/// the ABI encoding in `abi.rs`.
pub(crate) struct RawMap {
    name: String,
    data: MapData,
}

const BPF_MAP_LOOKUP_ELEM: libc::c_int = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_int = 2;
const BPF_MAP_DELETE_ELEM: libc::c_int = 3;
const BPF_MAP_GET_NEXT_KEY: libc::c_int = 4;

impl RawMap {
    fn fd(&self) -> RawFd {
        self.data.fd().as_fd().as_raw_fd()
    }

    fn syscall(&self, cmd: libc::c_int, key: *const u8, value: *mut u8) -> io::Result<()> {
        // union bpf_attr, map-elem arm: map_fd @0, key @8, value/next_key
        // @16, flags @24. The full 128 B union is passed zeroed.
        let mut attr = [0u8; 128];
        attr[0..4].copy_from_slice(&(self.fd() as u32).to_ne_bytes());
        attr[8..16].copy_from_slice(&(key as usize as u64).to_ne_bytes());
        attr[16..24].copy_from_slice(&(value as usize as u64).to_ne_bytes());
        // SAFETY: attr layout matches linux/bpf.h; key/value point at
        // caller buffers sized to the map's key/value sizes.
        let ret = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_mut_ptr(), attr.len()) };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(crate) fn lookup(&self, key: &[u8], value_len: usize) -> io::Result<Option<Vec<u8>>> {
        let mut value = vec![0u8; value_len];
        match self.syscall(BPF_MAP_LOOKUP_ELEM, key.as_ptr(), value.as_mut_ptr()) {
            Ok(()) => Ok(Some(value)),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn update(&self, key: &[u8], value: &[u8]) -> io::Result<()> {
        self.syscall(BPF_MAP_UPDATE_ELEM, key.as_ptr(), value.as_ptr().cast_mut())
    }

    pub(crate) fn delete(&self, key: &[u8]) -> io::Result<bool> {
        match self.syscall(BPF_MAP_DELETE_ELEM, key.as_ptr(), std::ptr::null_mut()) {
            Ok(()) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Next key after `prev` (`None` = first), for janitor scans.
    pub(crate) fn next_key(
        &self,
        prev: Option<&[u8]>,
        key_len: usize,
    ) -> io::Result<Option<Vec<u8>>> {
        let mut next = vec![0u8; key_len];
        let prev_ptr = prev.map_or(std::ptr::null(), <[u8]>::as_ptr);
        match self.syscall(BPF_MAP_GET_NEXT_KEY, prev_ptr, next.as_mut_ptr()) {
            Ok(()) => Ok(Some(next)),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Collect up to `budget` keys. Scan errors abort with the keys
    /// gathered so far dropped — the janitor retries next round.
    pub(crate) fn collect_keys(&self, key_len: usize, budget: usize) -> io::Result<Vec<Vec<u8>>> {
        let mut keys = Vec::new();
        let mut prev: Option<Vec<u8>> = None;
        while keys.len() < budget {
            match self.next_key(prev.as_deref(), key_len)? {
                Some(key) => {
                    prev = Some(key.clone());
                    keys.push(key);
                }
                None => break,
            }
        }
        Ok(keys)
    }

    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), String> {
        self.update(key, value)
            .map_err(|e| explain_bpf_error(&format!("populate eBPF map {}", self.name), &e))
    }
}

/// A loaded aya object plus the maps taken out of it for raw access.
/// Dropping detaches every program link and closes every map.
pub(crate) struct LoadedObject {
    ebpf: aya::Ebpf,
    maps: HashMap<String, Arc<RawMap>>,
}

impl LoadedObject {
    pub(crate) fn map(&self, name: &str) -> Arc<RawMap> {
        // Spec tables and populate code name the same maps; a miss here
        // is a programming error the spec-drift tests already exclude,
        // but stay panic-free: hand back a map that errors on use is
        // not possible, so this is the one expect in the module.
        self.maps
            .get(name)
            .cloned()
            .unwrap_or_else(|| panic!("eBPF map {name} was not taken from the object"))
    }
}

fn load_object(object: &[u8], specs: &[MapSpec], what: &str) -> Result<LoadedObject, String> {
    let prepared =
        prepare_object(object, specs).map_err(|e| format!("prepare {what} BPF object: {e}"))?;
    raise_memlock_limit();
    // aya wants the object buffer 4-byte aligned; a Vec<u8> usually is,
    // but guarantee it through a u32 backing store.
    let mut aligned = vec![0u32; prepared.len().div_ceil(4)];
    // SAFETY: aligned has room for prepared.len() bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(
            prepared.as_ptr(),
            aligned.as_mut_ptr().cast::<u8>(),
            prepared.len(),
        );
    }
    // SAFETY: same allocation, length is the prepared object length.
    let bytes =
        unsafe { std::slice::from_raw_parts(aligned.as_ptr().cast::<u8>(), prepared.len()) };
    let mut ebpf = aya::EbpfLoader::new()
        .load(bytes)
        .map_err(|e| explain_bpf_error(&format!("load {what} BPF object"), &e))?;
    let mut maps = HashMap::new();
    for spec in specs {
        let Some(map) = ebpf.take_map(spec.name) else {
            return Err(format!(
                "load {what} BPF object: map {} missing after load",
                spec.name
            ));
        };
        let data = match map {
            Map::Array(d)
            | Map::ArrayOfMaps(d)
            | Map::BloomFilter(d)
            | Map::CgroupArray(d)
            | Map::CgroupStorage(d)
            | Map::CgrpStorage(d)
            | Map::CpuMap(d)
            | Map::DevMap(d)
            | Map::DevMapHash(d)
            | Map::HashMap(d)
            | Map::HashOfMaps(d)
            | Map::InodeStorage(d)
            | Map::LpmTrie(d)
            | Map::LruHashMap(d)
            | Map::PerCpuArray(d)
            | Map::PerCpuCgroupStorage(d)
            | Map::PerCpuHashMap(d)
            | Map::PerCpuLruHashMap(d)
            | Map::PerfEventArray(d)
            | Map::ProgramArray(d)
            | Map::Queue(d)
            | Map::ReusePortSockArray(d)
            | Map::RingBuf(d)
            | Map::SockHash(d)
            | Map::SockMap(d)
            | Map::SkStorage(d)
            | Map::Stack(d)
            | Map::StackTraceMap(d)
            | Map::Unsupported(d)
            | Map::XskMap(d) => d,
        };
        maps.insert(
            spec.name.to_string(),
            Arc::new(RawMap {
                name: spec.name.to_string(),
                data,
            }),
        );
    }
    Ok(LoadedObject { ebpf, maps })
}

/// Snapshot of this host's interface addresses (loopback included),
/// for the host-address bypass tables. Upstream refreshes these on
/// interface changes; we snapshot at start (documented divergence).
pub(crate) fn host_addresses() -> Vec<IpAddr> {
    let mut addrs = Vec::new();
    // SAFETY: getifaddrs list walked and freed within this scope.
    unsafe {
        let mut ifaddrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifaddrs) != 0 {
            return addrs;
        }
        let mut cur = ifaddrs;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() {
                match (*ifa.ifa_addr).sa_family as i32 {
                    libc::AF_INET => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        addrs.push(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(
                            sa.sin_addr.s_addr,
                        ))));
                    }
                    libc::AF_INET6 => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        addrs.push(IpAddr::V6(std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifaddrs);
    }
    addrs.sort();
    addrs.dedup();
    addrs
}

fn split_host(addrs: &[IpAddr]) -> (Vec<Ipv4Net>, Vec<Ipv6Net>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for addr in addrs {
        match addr.to_canonical() {
            IpAddr::V4(ip) => {
                if let Ok(net) = Ipv4Net::new(ip, 32) {
                    v4.push(net);
                }
            }
            IpAddr::V6(ip) => {
                if let Ok(net) = Ipv6Net::new(ip, 128) {
                    v6.push(net);
                }
            }
        }
    }
    (v4, v6)
}

fn put_lpm4(map: &RawMap, nets: &[Ipv4Net]) -> Result<(), String> {
    for net in nets {
        map.put(&lpm4_key(*net), &[1])?;
    }
    Ok(())
}

fn put_lpm6(map: &RawMap, nets: &[Ipv6Net]) -> Result<(), String> {
    for net in nets {
        map.put(&lpm6_key(*net), &[1])?;
    }
    Ok(())
}

fn put_prefix_pair(
    object: &LoadedObject,
    v4_name: &str,
    v6_name: &str,
    prefixes: &[IpNet],
    capacity: u32,
    what: &str,
) -> Result<(usize, usize), String> {
    let (v4, v6) = compile_prefixes(prefixes);
    if v4.len() > capacity as usize || v6.len() > capacity as usize {
        return Err(format!(
            "{what} exceeds eBPF map capacity ({capacity} entries per family): \
             {} IPv4 + {} IPv6 prefixes",
            v4.len(),
            v6.len()
        ));
    }
    put_lpm4(&object.map(v4_name), &v4)?;
    put_lpm6(&object.map(v6_name), &v6)?;
    Ok((v4.len(), v6.len()))
}

fn put_ports(
    object: &LoadedObject,
    name: &str,
    ranges: &[meow_config::ebpf_listener::EbpfPortRange],
    enable_tcp: bool,
    enable_udp: bool,
) -> Result<bool, String> {
    let entries = compile_port_entries(ranges, enable_tcp, enable_udp)?;
    let map = object.map(name);
    for (protocol, port) in &entries {
        map.put(&port_key(*protocol, *port), &[1])?;
    }
    Ok(!entries.is_empty())
}

/// Socket cookie (`SO_COOKIE`) for self-bypass registration.
pub(crate) fn socket_cookie(fd: BorrowedFd<'_>) -> io::Result<u64> {
    let mut cookie: u64 = 0;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: cookie/len are valid out-params for SO_COOKIE.
    let ret = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            // libc crate omits SO_COOKIE on Android; value is 57 on
            // all Linux/Android architectures.
            57,
            (&mut cookie as *mut u64).cast(),
            &mut len,
        )
    };
    if ret == 0 {
        Ok(cookie)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Everything the cgroup backend needs that is not in the typed config.
pub(crate) struct CgroupParams<'a> {
    pub config: &'a EbpfLocalConfig,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub udp_timeout: u64,
    pub listener_port: u16,
    pub token_v4: Ipv4Net,
    pub token_v6: Option<Ipv6Net>,
    pub bypass_prefixes: &'a [IpNet],
    pub fakeip_v4: Option<Ipv4Net>,
    pub fakeip_v6: Option<Ipv6Net>,
    pub host_addrs: &'a [IpAddr],
    /// include-uid with include-android-user already expanded.
    pub include_uid: Vec<meow_config::ebpf_listener::EbpfUidRange>,
}

pub(crate) struct CgroupBackend {
    // Drop order is declaration order: attachments detach (and
    // restore any displaced netd placeholder) while the program
    // fds in `object` and the cgroup fd are still alive. Read only
    // by drop, hence the allow.
    #[allow(dead_code)]
    attachments: Vec<netd::CgroupAttachment>,
    object: LoadedObject,
    // Keeps the cgroup directory fd (and its flock) alive for the
    // attachments' lifetime.
    _cgroup_dir: File,
    /// `cgroup_socket_bypass` handle shared with the outbound
    /// self-bypass hook (`SelfBypassRegistration`), so dialer-side
    /// registration does not re-resolve the map per socket.
    socket_bypass_map: Arc<RawMap>,
    /// Whether the `sock_release` cleanup program attached. When it
    /// did not, bypass entries age out of the LRU map instead
    /// (upstream's `lru_fallback` cleanup mode).
    pub(crate) sock_release_attached: bool,
}

impl CgroupBackend {
    pub(crate) fn start(params: &CgroupParams<'_>) -> Result<Self, String> {
        let config = params.config;
        let (uid_entries, uid_default_bypass) =
            compile_uid_policy(&params.include_uid, &config.exclude_uid)?;
        let specs = objects::cgroup_map_specs(
            params.enable_tcp,
            params.enable_udp,
            config.state_capacity,
            uid_entries.len(),
        );
        let mut object = load_object(objects::CGROUP_OBJECT, &specs, "cgroup")?;

        // Policy tables first, control last: the programs only run
        // once attached, but a half-populated table must never be
        // observable if attach ordering changes.
        let (bypass4, bypass6) = put_prefix_pair(
            &object,
            "cgroup_bypass_ipv4",
            "cgroup_bypass_ipv6",
            params.bypass_prefixes,
            objects::MAX_BYPASS_CIDR_ENTRIES,
            "local bypass CIDR policy",
        )?;
        put_prefix_pair(
            &object,
            "cgroup_local_force_ipv4",
            "cgroup_local_force_ipv6",
            &config.bypass_exclude,
            objects::MAX_BYPASS_EXCLUDE_ENTRIES,
            "local bypass-exclude",
        )?;
        let (host4, host6) = split_host(params.host_addrs);
        put_lpm4(&object.map("cgroup_host_ipv4"), &host4)?;
        put_lpm6(&object.map("cgroup_host_ipv6"), &host6)?;
        let bypass_port = put_ports(
            &object,
            "cgroup_bypass_port",
            &config.bypass_port,
            params.enable_tcp,
            params.enable_udp,
        )?;
        let uid_map = object.map("cgroup_uid_policy");
        for (prefixlen, uid) in &uid_entries {
            uid_map.put(&uid_lpm_key(*prefixlen, *uid), &[1])?;
        }

        let ipv6 = params.token_v6.is_some();
        let mut flags = CG_FLAG_IPV4;
        if params.enable_tcp {
            flags |= CG_FLAG_TCP;
        }
        if params.enable_udp {
            flags |= CG_FLAG_UDP | CG_FLAG_UDP_FLOW;
        }
        if ipv6 {
            flags |= CG_FLAG_IPV6;
        }
        if !uid_entries.is_empty() || uid_default_bypass {
            flags |= CG_FLAG_UID_POLICY;
        }
        if uid_default_bypass {
            flags |= CG_FLAG_UID_DEFAULT_BYPASS;
        }
        if bypass4 > 0 {
            flags |= CG_FLAG_BYPASS_IPV4;
        }
        if bypass6 > 0 && ipv6 {
            flags |= CG_FLAG_BYPASS_IPV6;
        }
        if config.bypass_private_address {
            flags |= CG_FLAG_BYPASS_PRIVATE;
        }
        if !host4.is_empty() {
            flags |= CG_FLAG_HOST_IPV4;
        }
        if ipv6 && !host6.is_empty() {
            flags |= CG_FLAG_HOST_IPV6;
        }
        if params.fakeip_v4.is_some() {
            flags |= CG_FLAG_FAKEIP_IPV4;
        }
        if params.fakeip_v6.is_some() {
            flags |= CG_FLAG_FAKEIP_IPV6;
        }
        if bypass_port {
            flags |= CG_FLAG_BYPASS_PORT;
        }
        let host_mask = (1u32 << (32 - params.token_v4.prefix_len())) - 1;
        let (fakeip4_prefix, fakeip4_mask) = fakeip4_fields(params.fakeip_v4);
        let (fakeip6_prefix, fakeip6_mask) = fakeip6_fields(params.fakeip_v6);
        let mut control = CgroupControl {
            flags,
            udp_timeout_seconds: u32::try_from(params.udp_timeout).unwrap_or(u32::MAX),
            redirect_ipv4_prefix: u32::from(params.token_v4.network()) & !host_mask,
            redirect_ipv4_host_mask: host_mask,
            listener_port: params.listener_port,
            dns_mode: dns_mode_value(config.dns_mode),
            fakeip_ipv4_prefix: fakeip4_prefix,
            fakeip_ipv4_mask: fakeip4_mask,
            fakeip_ipv6_prefix: fakeip6_prefix,
            fakeip_ipv6_mask: fakeip6_mask,
            ..CgroupControl::default()
        };
        if let Some(token_v6) = params.token_v6 {
            control
                .redirect_ipv6_prefix
                .copy_from_slice(&token_v6.network().octets()[..8]);
        }
        object
            .map("cgroup_control")
            .put(&0u32.to_ne_bytes(), &control.to_bytes())?;

        // Default attach target is the visible cgroup v2 root from
        // mountinfo (upstream DetectCgroup2Root) — on Android that
        // is the netd hierarchy root wherever the ROM mounted it.
        let cgroup_path = config
            .cgroup_path
            .clone()
            .or_else(netd::detect_cgroup2_root)
            .unwrap_or_else(|| "/sys/fs/cgroup".to_string());
        if !std::path::Path::new(&cgroup_path)
            .join("cgroup.controllers")
            .exists()
        {
            return Err(format!(
                "local cgroup eBPF: {cgroup_path} is not a cgroup v2 hierarchy \
                 (no cgroup.controllers); set local.cgroup-path to the cgroup v2 \
                 directory to attach to"
            ));
        }
        let cgroup_dir = File::open(&cgroup_path)
            .map_err(|e| format!("local cgroup eBPF: open cgroup path {cgroup_path}: {e}"))?;
        let cgroup_fd = cgroup_dir.as_fd().as_raw_fd();
        // One local backend per cgroup (upstream additionally
        // supports multi-instance slots; not ported). The flock
        // makes stale-program reclaim safe: while we hold it, any
        // sb_ebpf_* program on the hooks is a previous run's
        // leftover, never a live peer's. If flock itself is
        // unavailable we skip reclaim and let the attach chain's
        // owner refusal speak.
        // SAFETY: plain flock on our own fd.
        let flock_ret = unsafe { libc::flock(cgroup_fd, libc::LOCK_EX | libc::LOCK_NB) };
        let reclaim = if flock_ret == 0 {
            true
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Err(format!(
                    "local cgroup eBPF: the exclusive lock on {cgroup_path} is already \
                     held, either by another active instance or by an earlier close \
                     that did not finish"
                ));
            }
            warn!(
                "ebpf local: flock {cgroup_path}: {err}; \
                 skipping stale-program reclaim"
            );
            false
        };

        let suffix = if params.enable_tcp && !params.enable_udp {
            "_tcp"
        } else if !params.enable_tcp && params.enable_udp {
            "_udp"
        } else {
            ""
        };
        let mut sock_addr_programs: Vec<String> = vec![format!("sb_ebpf_conn4_cookie{suffix}")];
        if params.enable_udp {
            sock_addr_programs.push("sb_ebpf_udp4_cookie".into());
            sock_addr_programs.push("sb_ebpf_urcv4_c".into());
        }
        if ipv6 {
            sock_addr_programs.push(format!("sb_ebpf_conn6_cookie{suffix}"));
            if params.enable_udp {
                sock_addr_programs.push("sb_ebpf_udp6_cookie".into());
                sock_addr_programs.push("sb_ebpf_urcv6_c".into());
            }
        } else {
            // IPv4-mapped destinations on v6 sockets still need the
            // mapped variants or they escape interception.
            sock_addr_programs.push(format!("sb_ebpf_conn6_mapped_cookie{suffix}"));
            if params.enable_udp {
                sock_addr_programs.push("sb_ebpf_udp6_mapped_cookie".into());
                sock_addr_programs.push("sb_ebpf_urcv6_mapped_c".into());
            }
        }
        // Reclaim a previous run's leftovers before attaching —
        // including handing a netd placeholder back to a hook a
        // crashed backend took over (see netd.rs). Hooks we are
        // about to attach, plus sock_release.
        if reclaim {
            let mut hooks: Vec<u32> = sock_addr_programs
                .iter()
                .filter_map(|name| netd::attach_type_for_program(name))
                .collect();
            if params.enable_udp {
                hooks.push(netd::ATTACH_INET_SOCK_RELEASE);
            }
            hooks.sort_unstable();
            hooks.dedup();
            for hook in hooks {
                netd::reclaim_stale_programs(cgroup_fd, hook).map_err(|e| {
                    format!("local cgroup eBPF: reclaim stale programs on {cgroup_path}: {e}")
                })?;
            }
        }
        let mut attachments: Vec<netd::CgroupAttachment> = Vec::new();
        let attach_all = |object: &mut LoadedObject,
                          attachments: &mut Vec<netd::CgroupAttachment>|
         -> Result<(), String> {
            for name in &sock_addr_programs {
                let program: &mut CgroupSockAddr = object
                    .ebpf
                    .program_mut(name)
                    .ok_or_else(|| format!("cgroup BPF program {name} missing from object"))?
                    .try_into()
                    .map_err(|e| explain_bpf_error(&format!("cgroup BPF program {name}"), &e))?;
                program.load().map_err(|e| {
                    explain_bpf_error(&format!("load cgroup BPF program {name}"), &e)
                })?;
                let prog_fd = program
                    .fd()
                    .map_err(|e| explain_bpf_error(&format!("cgroup BPF program {name}"), &e))?
                    .as_fd()
                    .as_raw_fd();
                let attach_type = netd::attach_type_for_program(name)
                    .ok_or_else(|| format!("cgroup BPF program {name} has no known hook"))?;
                let attachment = netd::attach_cgroup_program(cgroup_fd, name, prog_fd, attach_type)
                    .map_err(|e| {
                        format!(
                            "attach cgroup BPF program {name} ({}) to {cgroup_path}: {e}",
                            netd::hook_name(attach_type)
                        )
                    })?;
                info!(
                    "ebpf local: {name} attached to {} via {}",
                    netd::hook_name(attach_type),
                    attachment.mode().as_str()
                );
                attachments.push(attachment);
            }
            Ok(())
        };
        if let Err(e) = attach_all(&mut object, &mut attachments) {
            // Roll back in reverse, restoring any displaced netd
            // placeholder — a half-attached backend must not leave
            // hooks taken over with no interception behind them.
            while let Some(mut attachment) = attachments.pop() {
                if let Err(detach_err) = attachment.detach() {
                    warn!("ebpf local: rollback after attach failure: {detach_err}");
                }
            }
            return Err(e);
        }
        // Best effort, attached regardless of enable_udp: sock_release
        // deletes the socket's `cgroup_socket_bypass` entry (and UDP
        // redirect state) when the socket dies. Outbound dials register
        // a cookie per socket, TCP included, so without it entries only
        // age out of the LRU map (upstream's `lru_fallback` cleanup).
        // On Android 15+ the hook belongs to netd's accounting program
        // and is never taken over, so refusal there is expected and
        // degrades cleanup, never startup.
        let sock_release_attached = match attach_sock_release(&mut object, cgroup_fd) {
            Ok(attachment) => {
                info!(
                    "ebpf local: sock_release cleanup hook attached via {}",
                    attachment.mode().as_str()
                );
                attachments.push(attachment);
                true
            }
            Err(e) => {
                warn!(
                    "ebpf local: sock_release hook unavailable ({e}); \
                     self-bypass and UDP redirect entries will age out \
                     through the LRU maps"
                );
                false
            }
        };
        let displaced: Vec<String> = attachments
            .iter()
            .filter_map(|attachment| attachment.displaced_hook())
            .collect();
        if !displaced.is_empty() {
            warn!(
                "ebpf local: cgroup hooks held exclusively by another program were \
                 taken over and are handed back when this listener stops: {}",
                displaced.join(", ")
            );
        }
        info!(
            "ebpf local: cgroup programs attached to {cgroup_path} \
             (tcp={} udp={} ipv6={ipv6} listener_port={})",
            params.enable_tcp, params.enable_udp, params.listener_port
        );
        let socket_bypass_map = object.map("cgroup_socket_bypass");
        Ok(Self {
            attachments,
            object,
            _cgroup_dir: cgroup_dir,
            socket_bypass_map,
            sock_release_attached,
        })
    }

    /// Original destination for an accepted TCP connection; the entry
    /// is consumed (upstream `TakeOriginal`).
    pub(crate) fn take_tcp_original(&self, token: SocketAddr) -> Option<SocketAddr> {
        let key = ListenerKey::new(PROTO_TCP, token).to_bytes();
        let map = self.object.map("cgroup_tcp_redirect");
        let value = map.lookup(&key, 40).ok()??;
        let _ = map.delete(&key);
        OriginalDst::from_bytes(&value)?.destination()
    }

    /// Original destination for a UDP datagram. Entries stay (the
    /// recvmsg hook and later datagrams of the socket need them);
    /// recovery tables cover the just-released-socket race.
    pub(crate) fn udp_original(&self, token: SocketAddr) -> Option<SocketAddr> {
        let key = ListenerKey::new(PROTO_UDP, token).to_bytes();
        for name in ["cgroup_udp_redirect", "cgroup_udp_recovery"] {
            if let Ok(Some(value)) = self.object.map(name).lookup(&key, 40) {
                if let Some(dst) = OriginalDst::from_bytes(&value).and_then(|v| v.destination()) {
                    return Some(dst);
                }
            }
        }
        None
    }

    /// Register a socket as self-bypassed so its own traffic is never
    /// re-captured. Used for the internal listeners and DNS relay
    /// sockets; warn-only because those sockets are already bound and
    /// the private/host policy usually covers them anyway. Outbound
    /// dials go through the fail-closed dialer hook instead (see
    /// [`SelfBypassRegistration`]).
    pub(crate) fn register_self_bypass(&self, fd: BorrowedFd<'_>) {
        if let Err(e) = register_socket_cookie(&self.socket_bypass_map, fd) {
            warn!("ebpf local: register self-bypass socket: {e}");
        }
    }

    /// The bypass map handle, for activating the outbound hook once
    /// the backend (and its programs) are up.
    pub(crate) fn socket_bypass_map(&self) -> Arc<RawMap> {
        Arc::clone(&self.socket_bypass_map)
    }
}

/// One `SO_COOKIE` read + one bypass-map update — upstream
/// `SelfBypass.RegisterSocket` (`common/ebpf/self_bypass.go`, GPL-3.0).
/// A zero cookie is an error, not a silent skip: the BPF side treats
/// cookie 0 as never-bypassed, so registering it would pretend the
/// socket is covered when it is not.
fn register_socket_cookie(map: &RawMap, fd: BorrowedFd<'_>) -> io::Result<()> {
    let cookie = socket_cookie(fd)?;
    write_bypass_cookie(map, cookie)
}

fn write_bypass_cookie(map: &RawMap, cookie: u64) -> io::Result<()> {
    if cookie == 0 {
        return Err(io::Error::other(
            "socket returned an empty eBPF self-bypass cookie",
        ));
    }
    map.update(
        &cookie.to_ne_bytes(),
        &SOCKET_METADATA_SELF_BYPASS.to_ne_bytes(),
    )
    .map_err(|e| io::Error::new(e.kind(), format!("register eBPF self-bypass socket: {e}")))
}

/// Outbound self-bypass hook for one local-scope backend, registered
/// with the process-wide dialer registry
/// (`meow_common::register_self_bypass_hook`) *before* the cgroup
/// programs attach — upstream's prepare-then-attach order
/// (`listener/sing_ebpf/inbound.go` start). The bypass map only exists
/// once the backend loads its object, so registrations that arrive in
/// the startup window queue their cookies here and [`Self::activate`]
/// flushes them into the real map; a socket dialed during startup is
/// therefore covered by the same map the data plane checks, exactly
/// like upstream's pre-created shared map. After activation this is a
/// straight cookie→map write per socket.
///
/// Cleanup of map entries is the data plane's: `sock_release` deletes
/// on socket death when attached, otherwise the LRU map ages entries
/// out (see `CgroupBackend::sock_release_attached`).
pub(crate) struct SelfBypassRegistration {
    state: Mutex<SelfBypassState>,
}

enum SelfBypassState {
    /// Backend not up yet: queue cookies (bounded; overflow fails the
    /// dial closed rather than letting an unregistered socket out).
    Pending(Vec<u64>),
    /// Live map writer (cookie → bypass-map update). A closure so the
    /// pending/flush state machine is unit-testable without a BPF map.
    Active(CookieWriter),
}

type CookieWriter = Arc<dyn Fn(u64) -> io::Result<()> + Send + Sync>;

/// Startup-window queue bound. The window is one backend start; a
/// process dialing more than this many sockets inside it has bigger
/// problems, and failing those dials closed beats looping them.
const MAX_PENDING_BYPASS_COOKIES: usize = 65_536;

impl SelfBypassRegistration {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(SelfBypassState::Pending(Vec::new())),
        }
    }

    /// Point the hook at the live bypass map and flush queued
    /// cookies. Flush failures are warned, not fatal: the queued
    /// sockets are already connected (their dials succeeded under the
    /// queue's promise), and the LRU/`sock_release` lifecycle bounds
    /// any entry that did land.
    pub(crate) fn activate(&self, map: Arc<RawMap>) {
        let writer: CookieWriter = Arc::new(move |cookie| write_bypass_cookie(&map, cookie));
        self.activate_with(&writer);
    }

    fn activate_with(&self, writer: &CookieWriter) {
        let pending = {
            let mut state = self.state.lock().expect("self-bypass state poisoned");
            match std::mem::replace(&mut *state, SelfBypassState::Active(Arc::clone(writer))) {
                SelfBypassState::Pending(cookies) => cookies,
                SelfBypassState::Active(_) => Vec::new(),
            }
        };
        if !pending.is_empty() {
            info!(
                "ebpf local: flushing {} queued self-bypass socket cookies",
                pending.len()
            );
            for cookie in pending {
                if let Err(e) = (**writer)(cookie) {
                    warn!("ebpf local: flush queued self-bypass cookie: {e}");
                }
            }
        }
    }
}

impl meow_common::SelfBypassHook for SelfBypassRegistration {
    fn register_socket(&self, fd: RawFd) -> io::Result<()> {
        if fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "self-bypass registration on an invalid fd",
            ));
        }
        // SAFETY: the dialer owns `fd` for the call's duration and
        // only lends it for the cookie read.
        let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
        let cookie = socket_cookie(borrowed)
            .map_err(|e| io::Error::new(e.kind(), format!("read socket cookie: {e}")))?;
        if cookie == 0 {
            return Err(io::Error::other(
                "socket returned an empty eBPF self-bypass cookie",
            ));
        }
        // Clone the writer (or queue the cookie) under the lock; the
        // map syscall itself runs unlocked.
        let writer = {
            let mut state = self.state.lock().expect("self-bypass state poisoned");
            match &mut *state {
                SelfBypassState::Active(writer) => Some(Arc::clone(writer)),
                SelfBypassState::Pending(cookies) => {
                    if cookies.len() >= MAX_PENDING_BYPASS_COOKIES {
                        return Err(io::Error::other("eBPF self-bypass startup queue is full"));
                    }
                    cookies.push(cookie);
                    None
                }
            }
        };
        match writer {
            Some(writer) => writer(cookie),
            None => Ok(()),
        }
    }
}

fn attach_sock_release(
    object: &mut LoadedObject,
    cgroup_fd: RawFd,
) -> Result<netd::CgroupAttachment, String> {
    let program: &mut CgroupSock = object
        .ebpf
        .program_mut("sb_ebpf_rel_cookie")
        .ok_or("cgroup BPF program sb_ebpf_rel_cookie missing from object")?
        .try_into()
        .map_err(|e| explain_bpf_error("cgroup BPF program sb_ebpf_rel_cookie", &e))?;
    program.load().map_err(|e| e.to_string())?;
    let prog_fd = program.fd().map_err(|e| e.to_string())?.as_fd().as_raw_fd();
    netd::attach_cgroup_program(
        cgroup_fd,
        "sb_ebpf_rel_cookie",
        prog_fd,
        netd::ATTACH_INET_SOCK_RELEASE,
    )
}

pub(crate) struct SharedParams<'a> {
    pub config: &'a EbpfSharedConfig,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub udp_timeout: u64,
    pub tc_priority: u16,
    pub listener_port: u16,
    pub token_v4: Ipv4Net,
    pub token_v6: Option<Ipv6Net>,
    pub bypass_prefixes: &'a [IpNet],
    pub fakeip_v4: Option<Ipv4Net>,
    pub fakeip_v6: Option<Ipv6Net>,
    pub host_addrs: &'a [IpAddr],
}

pub(crate) struct SharedBackend {
    object: LoadedObject,
    pub(crate) interfaces: Vec<String>,
    /// `route_localnet` values to restore on drop (interface, previous).
    route_localnet_restore: Vec<(String, String)>,
}

impl SharedBackend {
    pub(crate) fn start(params: &SharedParams<'_>) -> Result<Self, String> {
        let config = params.config;
        let specs = objects::shared_map_specs(
            config.state_capacity,
            config.include_mac_address.len(),
            config.exclude_mac_address.len(),
        );
        let mut object = load_object(objects::SHARED_OBJECT, &specs, "shared-network")?;

        let (bypass4, bypass6) = put_prefix_pair(
            &object,
            "shared_bypass_ipv4",
            "shared_bypass_ipv6",
            params.bypass_prefixes,
            objects::MAX_BYPASS_CIDR_ENTRIES,
            "shared bypass CIDR policy",
        )?;
        put_prefix_pair(
            &object,
            "shared_shared_force_ipv4",
            "shared_shared_force_ipv6",
            &config.bypass_exclude,
            objects::MAX_BYPASS_EXCLUDE_ENTRIES,
            "shared bypass-exclude",
        )?;
        let (host4, host6) = split_host(params.host_addrs);
        put_lpm4(&object.map("shared_host_ipv4"), &host4)?;
        put_lpm6(&object.map("shared_host_ipv6"), &host6)?;
        let (include4, include6) = put_prefix_pair(
            &object,
            "shared_include_source_ipv4",
            "shared_include_source_ipv6",
            &config.include_source_cidr,
            objects::MAX_SOURCE_CIDR_ENTRIES,
            "shared include-source-cidr",
        )?;
        let (exclude4, exclude6) = put_prefix_pair(
            &object,
            "shared_exclude_source_ipv4",
            "shared_exclude_source_ipv6",
            &config.exclude_source_cidr,
            objects::MAX_SOURCE_CIDR_ENTRIES,
            "shared exclude-source-cidr",
        )?;
        for mac in &config.include_mac_address {
            object
                .map("shared_include_source_mac")
                .put(&mac_key(*mac), &[1])?;
        }
        for mac in &config.exclude_mac_address {
            object
                .map("shared_exclude_source_mac")
                .put(&mac_key(*mac), &[1])?;
        }
        let bypass_port = put_ports(
            &object,
            "shared_bypass_port",
            &config.bypass_port,
            params.enable_tcp,
            params.enable_udp,
        )?;

        let ipv6 = params.token_v6.is_some();
        let mut flags = SH_FLAG_IPV4;
        if ipv6 {
            flags |= SH_FLAG_IPV6;
        }
        if params.enable_tcp {
            flags |= SH_FLAG_TCP;
        }
        if params.enable_udp {
            flags |= SH_FLAG_UDP;
        }
        if !host4.is_empty() {
            flags |= SH_FLAG_HOST_IPV4;
        }
        if ipv6 && !host6.is_empty() {
            flags |= SH_FLAG_HOST_IPV6;
        }
        if bypass4 > 0 {
            flags |= SH_FLAG_BYPASS_IPV4;
        }
        if bypass6 > 0 && ipv6 {
            flags |= SH_FLAG_BYPASS_IPV6;
        }
        if include4 + include6 > 0 {
            flags |= SH_FLAG_INCLUDE_SOURCE;
        }
        if exclude4 + exclude6 > 0 {
            flags |= SH_FLAG_EXCLUDE_SOURCE;
        }
        if !config.include_mac_address.is_empty() {
            flags |= SH_FLAG_INCLUDE_SOURCE_MAC;
        }
        if !config.exclude_mac_address.is_empty() {
            flags |= SH_FLAG_EXCLUDE_SOURCE_MAC;
        }
        if config.bypass_private_address {
            flags |= SH_FLAG_BYPASS_PRIVATE;
        }
        // Bypass-flow cache: upstream turns it on whenever a policy
        // table can produce a bypass decision, so repeat packets skip
        // the policy walk.
        if flags
            & (SH_FLAG_BYPASS_IPV4
                | SH_FLAG_BYPASS_IPV6
                | SH_FLAG_INCLUDE_SOURCE
                | SH_FLAG_EXCLUDE_SOURCE
                | SH_FLAG_INCLUDE_SOURCE_MAC
                | SH_FLAG_EXCLUDE_SOURCE_MAC)
            != 0
        {
            flags |= SH_FLAG_BYPASS_FLOW_CACHE;
        }
        if bypass_port {
            flags |= SH_FLAG_BYPASS_PORT;
        }
        if params.fakeip_v4.is_some() {
            flags |= SH_FLAG_FAKEIP_IPV4;
        }
        if params.fakeip_v6.is_some() {
            flags |= SH_FLAG_FAKEIP_IPV6;
        }
        let (fakeip4_prefix, fakeip4_mask) = fakeip4_fields(params.fakeip_v4);
        let (fakeip6_prefix, fakeip6_mask) = fakeip6_fields(params.fakeip_v6);
        let mut control = SharedControl {
            enabled: 0,
            flags,
            listener_port: params.listener_port,
            dns_mode: dns_mode_value(config.dns_mode),
            token_ipv4_prefix: params.token_v4.network().octets(),
            token_ipv4_prefix_bits: params.token_v4.prefix_len(),
            fakeip_ipv4_prefix: fakeip4_prefix,
            fakeip_ipv4_mask: fakeip4_mask,
            fakeip_ipv6_prefix: fakeip6_prefix,
            fakeip_ipv6_mask: fakeip6_mask,
            udp_timeout_seconds: u32::try_from(params.udp_timeout).unwrap_or(u32::MAX),
            ..SharedControl::default()
        };
        if let Some(token_v6) = params.token_v6 {
            control.token_ipv6_prefix = token_v6.network().octets();
            control.token_ipv6_prefix_bits = token_v6.prefix_len();
        }
        let control_map = object.map("shared_control");
        control_map.put(&0u32.to_ne_bytes(), &control.to_bytes())?;

        // Decide the interface set before attaching anything:
        // allow-default-upstream=false skips the default-route
        // interface so shared interception cannot capture the box's
        // own upstream traffic.
        let default_upstreams = default_upstream_interfaces();
        let mut interfaces = Vec::new();
        for iface in &config.interface {
            if interface_index(iface).is_none() {
                // Hotspot/LAN interface may appear later (Android wlan2);
                // liuran001 tolerates this. Skip for now; restart the
                // core after enabling the hotspot to attach shared.
                warn!(
                    "ebpf shared: interface {iface} does not exist yet; \
                     skipping shared interception on it (restart core \
                     after the interface appears)"
                );
                continue;
            }
            if !config.allow_default_upstream && default_upstreams.contains(iface) {
                warn!(
                    "ebpf shared: skipping {iface}: it carries the default route and \
                     shared.allow-default-upstream is false"
                );
                continue;
            }
            interfaces.push(iface.clone());
        }
        if interfaces.is_empty() {
            warn!(
                "ebpf shared: no interface available to attach (missing or \
                 default upstream with allow-default-upstream=false); \
                 shared interception inactive until core restart"
            );
            return Ok(Self {
                object,
                interfaces,
                route_localnet_restore: Vec::new(),
            });
        }

        for name in ["singbox_shared_ingress", "singbox_shared_egress"] {
            let program: &mut SchedClassifier = object
                .ebpf
                .program_mut(name)
                .ok_or_else(|| format!("shared BPF program {name} missing from object"))?
                .try_into()
                .map_err(|e| explain_bpf_error(&format!("shared BPF program {name}"), &e))?;
            program
                .load()
                .map_err(|e| explain_bpf_error(&format!("load shared BPF program {name}"), &e))?;
        }
        let mut route_localnet_restore = Vec::new();
        for iface in &interfaces {
            attach_classifier(
                &mut object,
                "singbox_shared_ingress",
                iface,
                TcAttachType::Ingress,
                params.tc_priority,
            )?;
            attach_classifier(
                &mut object,
                "singbox_shared_egress",
                iface,
                TcAttachType::Egress,
                params.tc_priority,
            )?;
            // Replies leave with a 127.0.0.0/8 token source toward LAN
            // clients; the kernel drops those as martian unless
            // route_localnet is on for the egress interface.
            match enable_route_localnet(iface) {
                Ok(Some(previous)) => route_localnet_restore.push((iface.clone(), previous)),
                Ok(None) => {}
                Err(e) => warn!(
                    "ebpf shared: could not enable route_localnet on {iface}: {e}; \
                     UDP/TCP replies with token sources may be dropped as martian"
                ),
            }
        }

        control.enabled = 1;
        control_map.put(&0u32.to_ne_bytes(), &control.to_bytes())?;
        info!(
            "ebpf shared: packet-rewrite classifiers attached to {} \
             (tcp={} udp={} ipv6={ipv6} listener_port={})",
            interfaces.join(","),
            params.enable_tcp,
            params.enable_udp,
            params.listener_port
        );
        Ok(Self {
            object,
            interfaces,
            route_localnet_restore,
        })
    }

    /// Original destination + flow identity for a token-addressed
    /// packet/connection from `client`.
    pub(crate) fn lookup_original(
        &self,
        protocol: u8,
        client: SocketAddr,
        token: SocketAddr,
    ) -> Option<(SocketAddr, SharedListenerKey, SharedOriginalValue)> {
        let key = SharedListenerKey::new(protocol, client, token)?;
        let value = self
            .object
            .map("shared_flow_by_token")
            .lookup(&key.to_bytes(), 40)
            .ok()??;
        let value = SharedOriginalValue::from_bytes(&value)?;
        Some((value.destination()?, key, value))
    }

    pub(crate) fn flow_by_original_map(&self) -> Arc<RawMap> {
        self.object.map("shared_flow_by_original")
    }

    pub(crate) fn flow_by_token_map(&self) -> Arc<RawMap> {
        self.object.map("shared_flow_by_token")
    }

    /// Delete both halves of a flow (janitor / TCP close release).
    pub(crate) fn delete_flow(&self, key: &SharedListenerKey, value: &SharedOriginalValue) {
        let _ = self
            .object
            .map("shared_flow_by_token")
            .delete(&key.to_bytes());
        let mut original = SharedOriginalKey {
            ifindex: value.ifindex,
            family: key.family,
            protocol: key.protocol,
            client_port: key.client_port,
            original_port: value.port,
            client_addr: key.client_addr,
            original_addr: value.addr,
            ..SharedOriginalKey::default()
        };
        original.reserved = 0;
        let _ = self
            .object
            .map("shared_flow_by_original")
            .delete(&original.to_bytes());
    }
}

impl Drop for SharedBackend {
    fn drop(&mut self) {
        for (iface, previous) in &self.route_localnet_restore {
            let path = format!("/proc/sys/net/ipv4/conf/{iface}/route_localnet");
            if let Err(e) = std::fs::write(&path, previous) {
                warn!("ebpf shared: restore route_localnet on {iface}: {e}");
            }
        }
    }
}

fn attach_classifier(
    object: &mut LoadedObject,
    program_name: &str,
    iface: &str,
    attach_type: TcAttachType,
    priority: u16,
) -> Result<(), String> {
    if let Err(e) = tc::qdisc_add_clsact(iface) {
        // AlreadyAttached is the normal case when another tool (or a
        // previous listener) owns the clsact qdisc.
        if !matches!(e, aya::programs::tc::TcError::AlreadyAttached) {
            return Err(explain_bpf_error(
                &format!("add clsact qdisc on {iface}"),
                &e,
            ));
        }
    }
    let program: &mut SchedClassifier = object
        .ebpf
        .program_mut(program_name)
        .ok_or_else(|| format!("BPF program {program_name} missing from object"))?
        .try_into()
        .map_err(|e| explain_bpf_error(&format!("BPF program {program_name}"), &e))?;
    // Legacy clsact attach (not TCX) so tc-priority ordering against
    // other clsact filters is honoured on every kernel.
    program
        .attach_with_options(
            iface,
            attach_type,
            TcAttachOptions::Netlink(NlOptions {
                priority,
                ..NlOptions::default()
            }),
        )
        .map_err(|e| {
            explain_bpf_error(
                &format!("attach {program_name} to {iface} ({attach_type:?})"),
                &e,
            )
        })?;
    Ok(())
}

pub(crate) fn interface_index(name: &str) -> Option<u32> {
    let cname = CString::new(name).ok()?;
    // SAFETY: cname is a valid NUL-terminated string.
    let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    (index != 0).then_some(index)
}

/// Interfaces carrying a default route, from /proc (simplified
/// upstream equivalent: it watches netlink; we snapshot at start, so a
/// later default-route change is not re-evaluated).
fn default_upstream_interfaces() -> Vec<String> {
    let mut ifaces = Vec::new();
    if let Ok(route) = std::fs::read_to_string("/proc/net/route") {
        for line in route.lines().skip(1) {
            let mut fields = line.split_whitespace();
            let (Some(iface), Some(dest)) = (fields.next(), fields.next()) else {
                continue;
            };
            if dest == "00000000" && !ifaces.iter().any(|i| i == iface) {
                ifaces.push(iface.to_string());
            }
        }
    }
    if let Ok(route) = std::fs::read_to_string("/proc/net/ipv6_route") {
        for line in route.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // dest(32 hex) plen src plen nexthop metric refcnt use flags iface
            if fields.len() >= 10
                && fields[0].chars().all(|c| c == '0')
                && fields[1] == "00"
                && !ifaces.iter().any(|i| i == fields[9])
            {
                ifaces.push(fields[9].to_string());
            }
        }
    }
    ifaces
}

/// Set `route_localnet=1`; returns the previous value when it changed
/// (so drop can restore), `None` when it was already on.
fn enable_route_localnet(iface: &str) -> io::Result<Option<String>> {
    let path = format!("/proc/sys/net/ipv4/conf/{iface}/route_localnet");
    let previous = std::fs::read_to_string(&path)?;
    if previous.trim() == "1" {
        return Ok(None);
    }
    std::fs::write(&path, "1")?;
    Ok(Some(previous.trim().to_string()))
}

/// FakeIP ICMP echo-reply classifier attached on the shared
/// interfaces' ingress (upstream `fakeip_icmp` shared variant).
pub(crate) struct FakeipIcmpBackend {
    _object: LoadedObject,
}

impl FakeipIcmpBackend {
    pub(crate) fn start_shared(
        interfaces: &[String],
        tc_priority: u16,
        ipv6: bool,
        fakeip_v4: Option<Ipv4Net>,
        fakeip_v6: Option<Ipv6Net>,
    ) -> Result<Self, String> {
        let specs = objects::fakeip_icmp_map_specs();
        let mut object = load_object(objects::FAKEIP_ICMP_OBJECT, &specs, "fakeip-icmp")?;
        let mut flags = ICMP_FLAG_ENABLED | ICMP_FLAG_IPV4;
        if ipv6 {
            flags |= ICMP_FLAG_SHARED_IPV6;
        }
        if fakeip_v4.is_some() {
            flags |= ICMP_FLAG_FAKEIP_IPV4;
        }
        if fakeip_v6.is_some() {
            flags |= ICMP_FLAG_FAKEIP_IPV6;
        }
        let (fakeip4_prefix, fakeip4_mask) = fakeip4_fields(fakeip_v4);
        let (fakeip6_prefix, fakeip6_mask) = fakeip6_fields(fakeip_v6);
        let control = FakeipIcmpControl {
            flags,
            fakeip_ipv4_prefix: fakeip4_prefix,
            fakeip_ipv4_mask: fakeip4_mask,
            fakeip_ipv6_prefix: fakeip6_prefix,
            fakeip_ipv6_mask: fakeip6_mask,
        };
        object
            .map("fakeip_icmp_control")
            .put(&0u32.to_ne_bytes(), &control.to_bytes())?;
        for name in [
            "singbox_fakeip_icmp_shared_reply_ethernet",
            "singbox_fakeip_icmp_shared_reply_raw_ip",
        ] {
            let program: &mut SchedClassifier = object
                .ebpf
                .program_mut(name)
                .ok_or_else(|| format!("fakeip-icmp BPF program {name} missing"))?
                .try_into()
                .map_err(|e| explain_bpf_error(&format!("fakeip-icmp program {name}"), &e))?;
            program
                .load()
                .map_err(|e| explain_bpf_error(&format!("load fakeip-icmp program {name}"), &e))?;
        }
        for iface in interfaces {
            // Ethernet-framed interfaces get the ethernet variant;
            // raw-IP devices (tun-style, ARPHRD_NONE/LOOPBACK) the
            // raw variant. /sys/class/net/<iface>/type is ARPHRD.
            let arphrd = std::fs::read_to_string(format!("/sys/class/net/{iface}/type"))
                .ok()
                .and_then(|text| text.trim().parse::<u32>().ok());
            let program = if arphrd == Some(1) {
                "singbox_fakeip_icmp_shared_reply_ethernet"
            } else {
                "singbox_fakeip_icmp_shared_reply_raw_ip"
            };
            attach_classifier(
                &mut object,
                program,
                iface,
                TcAttachType::Ingress,
                tc_priority,
            )?;
        }
        info!(
            "ebpf shared: fakeip-icmp echo reply attached to {}",
            interfaces.join(",")
        );
        Ok(Self { _object: object })
    }
}

/// Local-table routes for the token prefixes on `lo`, removed on drop
/// when this instance added them. Simplified upstream equivalent: no
/// per-interface route reconciliation (sockets bound to a device with
/// SO_BINDTODEVICE may not reach the token prefix — documented), no
/// foreign-route adoption.
pub(crate) struct LocalRoutes {
    added: Vec<IpNet>,
}

impl LocalRoutes {
    pub(crate) fn install(prefixes: &[IpNet]) -> Self {
        let mut added = Vec::new();
        for prefix in prefixes {
            match route_request(*prefix, true) {
                Ok(()) => added.push(*prefix),
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                    info!("ebpf: local route for token prefix {prefix} already present");
                }
                Err(e) => warn!(
                    "ebpf: could not install local route for token prefix {prefix}: {e}; \
                     redirected traffic may not reach the internal listener \
                     (needs CAP_NET_ADMIN)"
                ),
            }
        }
        Self { added }
    }
}

impl Drop for LocalRoutes {
    fn drop(&mut self) {
        for prefix in &self.added {
            if let Err(e) = route_request(*prefix, false) {
                warn!("ebpf: remove local route for token prefix {prefix}: {e}");
            }
        }
    }
}

fn route_request(prefix: IpNet, add: bool) -> io::Result<()> {
    use netlink_packet_core::{
        NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL,
        NLM_F_REQUEST,
    };
    use netlink_packet_route::route::{
        RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
    };
    use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
    use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr as NlSocketAddr};

    let lo = interface_index("lo").ok_or_else(|| io::Error::other("no lo interface"))?;
    let mut message = RouteMessage::default();
    message.header.address_family = match prefix {
        IpNet::V4(_) => AddressFamily::Inet,
        IpNet::V6(_) => AddressFamily::Inet6,
    };
    message.header.destination_prefix_length = prefix.prefix_len();
    message.header.table = 255; // RT_TABLE_LOCAL
    message.header.protocol = RouteProtocol::Other(83);
    message.header.scope = RouteScope::Host;
    message.header.kind = RouteType::Local;
    message
        .attributes
        .push(RouteAttribute::Destination(RouteAddress::from(
            prefix.network(),
        )));
    message.attributes.push(RouteAttribute::Oif(lo));

    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.connect(&NlSocketAddr::new(0, 0))?;
    let payload = if add {
        RouteNetlinkMessage::NewRoute(message)
    } else {
        RouteNetlinkMessage::DelRoute(message)
    };
    let mut header = NetlinkHeader::default();
    header.flags = NLM_F_REQUEST | NLM_F_ACK | if add { NLM_F_CREATE | NLM_F_EXCL } else { 0 };
    header.sequence_number = 1;
    let mut packet = NetlinkMessage::new(header, NetlinkPayload::from(payload));
    packet.finalize();
    let mut buf = vec![0; packet.header.length as usize];
    packet.serialize(&mut buf);
    socket.send(&buf, 0)?;
    let mut reply = vec![0u8; 4096];
    loop {
        let len = socket.recv(&mut &mut reply[..], 0)?;
        let mut offset = 0;
        while offset < len {
            let msg = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&reply[offset..len])
                .map_err(|e| io::Error::other(format!("netlink: {e}")))?;
            let msg_len = msg.header.length as usize;
            if msg_len == 0 {
                break;
            }
            offset += (msg_len + 3) & !3;
            if let NetlinkPayload::Error(e) = msg.payload {
                return match e.code {
                    None => Ok(()),
                    Some(_) => Err(e.to_io()),
                };
            }
        }
    }
}

#[cfg(test)]
mod self_bypass_tests {
    use super::*;
    use meow_common::SelfBypassHook;
    use std::os::fd::AsRawFd;

    fn udp_socket() -> std::net::UdpSocket {
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap()
    }

    fn recording_writer() -> (CookieWriter, Arc<Mutex<Vec<u64>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        (
            Arc::new(move |cookie| {
                sink.lock().unwrap().push(cookie);
                Ok(())
            }),
            seen,
        )
    }

    #[test]
    fn pending_cookies_flush_on_activate_then_write_through() {
        let registration = SelfBypassRegistration::new();
        let sock_a = udp_socket();
        let sock_b = udp_socket();
        // Startup window: dials succeed, cookies queue.
        registration.register_socket(sock_a.as_raw_fd()).unwrap();
        registration.register_socket(sock_b.as_raw_fd()).unwrap();

        let (writer, seen) = recording_writer();
        registration.activate_with(&writer);
        let flushed = seen.lock().unwrap().clone();
        assert_eq!(flushed.len(), 2);
        assert!(flushed.iter().all(|cookie| *cookie != 0));
        assert_ne!(flushed[0], flushed[1]);

        // After activation: straight write-through, same cookie for
        // the same socket (duplicate registration is idempotent at
        // the map).
        registration.register_socket(sock_a.as_raw_fd()).unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[2], flushed[0]);
    }

    #[test]
    fn pending_queue_overflow_fails_closed() {
        let registration = SelfBypassRegistration::new();
        {
            let mut state = registration.state.lock().unwrap();
            *state = SelfBypassState::Pending(vec![1; MAX_PENDING_BYPASS_COOKIES]);
        }
        let sock = udp_socket();
        let err = registration.register_socket(sock.as_raw_fd()).unwrap_err();
        assert!(err.to_string().contains("queue is full"), "{err}");
    }

    #[test]
    fn bad_fd_is_an_error_not_a_silent_skip() {
        let registration = SelfBypassRegistration::new();
        let (writer, seen) = recording_writer();
        registration.activate_with(&writer);
        assert!(registration.register_socket(-1).is_err());
        assert!(seen.lock().unwrap().is_empty());
    }
}
