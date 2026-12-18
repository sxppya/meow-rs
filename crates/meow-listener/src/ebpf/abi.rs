//! Userspace mirror of the vendored BPF ABI (`assets/ebpf/native/abi.h`,
//! `shared_network.h`, `fakeip_icmp.bpf.c`). Field order, sizes and
//! offsets are pinned by tests against the C `_Static_assert`s.
//!
//! Byte-order contract (matching the Go userspace, which marshals its
//! structs in host order): scalar fields are native-endian — the loader
//! embeds the `_bpfel`/`_bpfeb` object matching the target, so native
//! order is the object's order. Address byte arrays are network order.
//! Two exceptions, both inherited from the BPF side:
//! - `cgroup_control.redirect_ipv4_prefix` is the prefix address read as
//!   a big-endian u32 (`127.128.0.0` → `0x7f80_0000`), stored native.
//! - UID LPM keys carry the UID big-endian (the program `swap32`s the
//!   uid before memcpy-ing it into the key).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ipnet::IpNet;
use meow_config::ebpf_listener::{EbpfDnsMode, EbpfPortRange, EbpfUidRange};

pub(crate) const AF_INET: u8 = 2;
pub(crate) const AF_INET6: u8 = 10;
pub(crate) const PROTO_TCP: u8 = 6;
pub(crate) const PROTO_UDP: u8 = 17;

// cgroup control flags (abi.h SB_EBPF_CGROUP_FLAG_*).
pub(crate) const CG_FLAG_TCP: u32 = 1 << 0;
pub(crate) const CG_FLAG_UDP: u32 = 1 << 1;
pub(crate) const CG_FLAG_IPV4: u32 = 1 << 2;
pub(crate) const CG_FLAG_IPV6: u32 = 1 << 3;
pub(crate) const CG_FLAG_UID_POLICY: u32 = 1 << 5;
pub(crate) const CG_FLAG_UID_DEFAULT_BYPASS: u32 = 1 << 6;
pub(crate) const CG_FLAG_BYPASS_IPV4: u32 = 1 << 7;
pub(crate) const CG_FLAG_BYPASS_IPV6: u32 = 1 << 8;
pub(crate) const CG_FLAG_UDP_FLOW: u32 = 1 << 10;
pub(crate) const CG_FLAG_BYPASS_PRIVATE: u32 = 1 << 11;
pub(crate) const CG_FLAG_HOST_IPV4: u32 = 1 << 13;
pub(crate) const CG_FLAG_HOST_IPV6: u32 = 1 << 14;
pub(crate) const CG_FLAG_FAKEIP_IPV4: u32 = 1 << 15;
pub(crate) const CG_FLAG_FAKEIP_IPV6: u32 = 1 << 16;
pub(crate) const CG_FLAG_BYPASS_PORT: u32 = 1 << 17;

/// `SB_EBPF_SOCKET_METADATA_SELF_BYPASS`: value written into
/// `cgroup_socket_bypass` for sockets that must never be re-captured.
pub(crate) const SOCKET_METADATA_SELF_BYPASS: u32 = 1 << 0;

// shared control flags (shared_network.h SB_SHARED_FLAG_*).
pub(crate) const SH_FLAG_IPV4: u32 = 1 << 0;
pub(crate) const SH_FLAG_IPV6: u32 = 1 << 1;
pub(crate) const SH_FLAG_TCP: u32 = 1 << 2;
pub(crate) const SH_FLAG_UDP: u32 = 1 << 3;
pub(crate) const SH_FLAG_HOST_IPV4: u32 = 1 << 5;
pub(crate) const SH_FLAG_HOST_IPV6: u32 = 1 << 6;
pub(crate) const SH_FLAG_BYPASS_IPV4: u32 = 1 << 7;
pub(crate) const SH_FLAG_BYPASS_IPV6: u32 = 1 << 8;
pub(crate) const SH_FLAG_INCLUDE_SOURCE: u32 = 1 << 9;
pub(crate) const SH_FLAG_EXCLUDE_SOURCE: u32 = 1 << 10;
pub(crate) const SH_FLAG_INCLUDE_SOURCE_MAC: u32 = 1 << 11;
pub(crate) const SH_FLAG_EXCLUDE_SOURCE_MAC: u32 = 1 << 12;
pub(crate) const SH_FLAG_BYPASS_PRIVATE: u32 = 1 << 13;
pub(crate) const SH_FLAG_BYPASS_FLOW_CACHE: u32 = 1 << 14;
pub(crate) const SH_FLAG_BYPASS_PORT: u32 = 1 << 15;
pub(crate) const SH_FLAG_FAKEIP_IPV4: u32 = 1 << 16;
pub(crate) const SH_FLAG_FAKEIP_IPV6: u32 = 1 << 17;

// fakeip_icmp control flags (fakeip_icmp.bpf.c SB_FAKEIP_ICMP_FLAG_*).
pub(crate) const ICMP_FLAG_ENABLED: u32 = 1 << 0;
pub(crate) const ICMP_FLAG_IPV4: u32 = 1 << 1;
#[allow(dead_code)] // local-TC variant; only the shared flag is used
pub(crate) const ICMP_FLAG_LOCAL_IPV6: u32 = 1 << 2;
pub(crate) const ICMP_FLAG_SHARED_IPV6: u32 = 1 << 3;
pub(crate) const ICMP_FLAG_FAKEIP_IPV4: u32 = 1 << 4;
pub(crate) const ICMP_FLAG_FAKEIP_IPV6: u32 = 1 << 5;

/// DNS mode as the BPF programs number it (both objects agree).
pub(crate) fn dns_mode_value(mode: EbpfDnsMode) -> u16 {
    match mode {
        EbpfDnsMode::Hijack => 0,
        EbpfDnsMode::RespectPolicy => 1,
        EbpfDnsMode::Off => 2,
    }
}

/// Serialize a `#[repr(C)]` ABI struct. Every field of the structs below
/// is an integer or byte array with no padding beyond what the C layout
/// has, and the tests pin size/offset, so the raw bytes are the ABI.
fn as_bytes<T>(value: &T) -> &[u8] {
    // SAFETY: callers only pass the repr(C) plain-data structs defined in
    // this module; the slice borrows `value` and is copied out by
    // `to_vec` before it can dangle.
    unsafe {
        std::slice::from_raw_parts((value as *const T).cast::<u8>(), std::mem::size_of::<T>())
    }
}

/// `struct sb_ebpf_cgroup_control` (72 B).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct CgroupControl {
    pub flags: u32,
    pub reserved: u32,
    pub udp_timeout_seconds: u32,
    pub redirect_ipv4_prefix: u32,
    pub redirect_ipv4_host_mask: u32,
    pub listener_port: u16,
    pub dns_mode: u16,
    pub redirect_ipv6_prefix: [u8; 8],
    pub fakeip_ipv4_prefix: [u8; 4],
    pub fakeip_ipv4_mask: [u8; 4],
    pub fakeip_ipv6_prefix: [u8; 16],
    pub fakeip_ipv6_mask: [u8; 16],
}

impl CgroupControl {
    pub(crate) fn to_bytes(self) -> Vec<u8> {
        as_bytes(&self).to_vec()
    }
}

/// `struct sb_ebpf_listener_key` (20 B): token lookup key for the local
/// cgroup redirect maps.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ListenerKey {
    pub family: u8,
    pub protocol: u8,
    pub listener_port: u16,
    pub token_addr: [u8; 16],
}

impl ListenerKey {
    pub(crate) fn new(protocol: u8, token: SocketAddr) -> Self {
        let mut key = Self {
            protocol,
            listener_port: token.port(),
            ..Self::default()
        };
        encode_addr(&mut key.family, &mut key.token_addr, token.ip());
        key
    }

    pub(crate) fn to_bytes(self) -> Vec<u8> {
        as_bytes(&self).to_vec()
    }
}

/// `struct sb_ebpf_original_dst` (40 B).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct OriginalDst {
    pub family: u8,
    pub protocol: u8,
    pub port: u16,
    pub addr: [u8; 16],
    pub flags: u8,
    pub reserved: [u8; 3],
    pub socket_cookie: u64,
    pub created_at_ns: u64,
}

impl OriginalDst {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < std::mem::size_of::<Self>() {
            return None;
        }
        let mut value = Self::default();
        // SAFETY: plain-data repr(C) struct; source length checked.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                (&mut value as *mut Self).cast::<u8>(),
                std::mem::size_of::<Self>(),
            );
        }
        Some(value)
    }

    /// The original destination, or `None` for a family/port the BPF
    /// side should never have stored.
    pub(crate) fn destination(&self) -> Option<SocketAddr> {
        if self.port == 0 {
            return None;
        }
        decode_addr(self.family, &self.addr).map(|ip| SocketAddr::new(ip, self.port))
    }
}

/// `struct sb_shared_control` (80 B).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct SharedControl {
    pub enabled: u32,
    pub flags: u32,
    pub listener_port: u16,
    pub dns_mode: u16,
    pub token_ipv4_prefix: [u8; 4],
    pub token_ipv4_prefix_bits: u8,
    pub token_ipv6_prefix_bits: u8,
    pub reserved2: [u8; 2],
    pub token_ipv6_prefix: [u8; 16],
    pub udp_timeout_seconds: u32,
    pub fakeip_ipv4_prefix: [u8; 4],
    pub fakeip_ipv4_mask: [u8; 4],
    pub fakeip_ipv6_prefix: [u8; 16],
    pub fakeip_ipv6_mask: [u8; 16],
}

impl SharedControl {
    pub(crate) fn to_bytes(self) -> Vec<u8> {
        as_bytes(&self).to_vec()
    }
}

/// `struct sb_shared_listener_key` (40 B): token lookup key for
/// `shared_flow_by_token` (client included — LAN clients may collide on
/// token alone).
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SharedListenerKey {
    pub family: u8,
    pub protocol: u8,
    pub listener_port: u16,
    pub token_addr: [u8; 16],
    pub client_port: u16,
    pub reserved: u16,
    pub client_addr: [u8; 16],
}

impl SharedListenerKey {
    pub(crate) fn new(protocol: u8, client: SocketAddr, token: SocketAddr) -> Option<Self> {
        let mut key = Self {
            protocol,
            listener_port: token.port(),
            client_port: client.port(),
            ..Self::default()
        };
        encode_addr(&mut key.family, &mut key.token_addr, token.ip());
        let mut client_family = 0;
        encode_addr(&mut client_family, &mut key.client_addr, client.ip());
        (client_family == key.family).then_some(key)
    }

    pub(crate) fn to_bytes(self) -> Vec<u8> {
        as_bytes(&self).to_vec()
    }
}

/// `struct sb_shared_original_key` (44 B): `shared_flow_by_original` key.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SharedOriginalKey {
    pub ifindex: u32,
    pub family: u8,
    pub protocol: u8,
    pub client_port: u16,
    pub original_port: u16,
    pub reserved: u16,
    pub client_addr: [u8; 16],
    pub original_addr: [u8; 16],
}

impl SharedOriginalKey {
    pub(crate) fn to_bytes(self) -> Vec<u8> {
        as_bytes(&self).to_vec()
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < std::mem::size_of::<Self>() {
            return None;
        }
        let mut value = Self::default();
        // SAFETY: plain-data repr(C) struct; source length checked.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                (&mut value as *mut Self).cast::<u8>(),
                std::mem::size_of::<Self>(),
            );
        }
        Some(value)
    }
}

/// `struct sb_shared_token_value` (40 B): `shared_flow_by_original` value.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct SharedTokenValue {
    pub token_addr: [u8; 16],
    pub generation: u64,
    pub last_seen_ns: u64,
    pub reserved: u64,
}

impl SharedTokenValue {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < std::mem::size_of::<Self>() {
            return None;
        }
        let mut value = Self::default();
        // SAFETY: plain-data repr(C) struct; source length checked.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                (&mut value as *mut Self).cast::<u8>(),
                std::mem::size_of::<Self>(),
            );
        }
        Some(value)
    }
}

/// `struct sb_shared_original_value` (40 B): `shared_flow_by_token` value.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct SharedOriginalValue {
    pub family: u8,
    pub protocol: u8,
    pub port: u16,
    pub addr: [u8; 16],
    pub ifindex: u32,
    pub generation: u64,
    pub source_mac: [u8; 6],
    pub reserved2: [u8; 2],
}

impl SharedOriginalValue {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < std::mem::size_of::<Self>() {
            return None;
        }
        let mut value = Self::default();
        // SAFETY: plain-data repr(C) struct; source length checked.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                (&mut value as *mut Self).cast::<u8>(),
                std::mem::size_of::<Self>(),
            );
        }
        Some(value)
    }

    pub(crate) fn destination(&self) -> Option<SocketAddr> {
        if self.port == 0 {
            return None;
        }
        decode_addr(self.family, &self.addr).map(|ip| SocketAddr::new(ip, self.port))
    }
}

/// `struct sb_fakeip_icmp_control` (44 B).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct FakeipIcmpControl {
    pub flags: u32,
    pub fakeip_ipv4_prefix: [u8; 4],
    pub fakeip_ipv4_mask: [u8; 4],
    pub fakeip_ipv6_prefix: [u8; 16],
    pub fakeip_ipv6_mask: [u8; 16],
}

impl FakeipIcmpControl {
    pub(crate) fn to_bytes(self) -> Vec<u8> {
        as_bytes(&self).to_vec()
    }
}

/// Write `ip` into an ABI `(family, addr[16])` pair. IPv4-mapped IPv6
/// canonicalizes to IPv4, matching Go's `netip.Addr.Unmap` everywhere.
pub(crate) fn encode_addr(family: &mut u8, addr: &mut [u8; 16], ip: IpAddr) {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            *family = AF_INET;
            addr[..4].copy_from_slice(&v4.octets());
            addr[4..].fill(0);
        }
        IpAddr::V6(v6) => {
            *family = AF_INET6;
            addr.copy_from_slice(&v6.octets());
        }
    }
}

pub(crate) fn decode_addr(family: u8, addr: &[u8; 16]) -> Option<IpAddr> {
    match family {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::new(
            addr[0], addr[1], addr[2], addr[3],
        ))),
        AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(*addr)).to_canonical()),
        _ => None,
    }
}

/// LPM trie key bytes for an IPv4 prefix: `prefixlen` (native u32) +
/// network-order address. Also the host-table key shape (prefixlen 32,
/// in a HASH map upstream).
pub(crate) fn lpm4_key(net: ipnet::Ipv4Net) -> Vec<u8> {
    let mut key = Vec::with_capacity(8);
    key.extend_from_slice(&u32::from(net.prefix_len()).to_ne_bytes());
    key.extend_from_slice(&net.network().octets());
    key
}

/// LPM trie key bytes for an IPv6 prefix (prefixlen 128 for host keys).
pub(crate) fn lpm6_key(net: ipnet::Ipv6Net) -> Vec<u8> {
    let mut key = Vec::with_capacity(20);
    key.extend_from_slice(&u32::from(net.prefix_len()).to_ne_bytes());
    key.extend_from_slice(&net.network().octets());
    key
}

/// Split a mixed prefix list into per-family lists, unmapping
/// IPv4-mapped IPv6 prefixes (`::ffff:a.b.c.d/120` → `a.b.c.d/24`) and
/// dropping prefixes contained in another listed prefix of the same
/// family (upstream compiles through an IP set; containment dedupe is
/// the part that matters for map capacity, exact set minimization is
/// not reproduced). Invalid entries are skipped — the config layer and
/// rule providers only hand over parsed CIDRs.
pub(crate) fn compile_prefixes(prefixes: &[IpNet]) -> (Vec<ipnet::Ipv4Net>, Vec<ipnet::Ipv6Net>) {
    let mut v4: Vec<ipnet::Ipv4Net> = Vec::new();
    let mut v6: Vec<ipnet::Ipv6Net> = Vec::new();
    for prefix in prefixes {
        match prefix {
            IpNet::V4(net) => v4.push(net.trunc()),
            IpNet::V6(net) => {
                let addr = net.network();
                if let Some(mapped) = addr.to_ipv4_mapped() {
                    if net.prefix_len() >= 96 {
                        if let Ok(unmapped) = ipnet::Ipv4Net::new(mapped, net.prefix_len() - 96) {
                            v4.push(unmapped.trunc());
                            continue;
                        }
                    }
                }
                v6.push(net.trunc());
            }
        }
    }
    v4.sort_by_key(|n| (u32::from(n.network()), n.prefix_len()));
    v4.dedup();
    let v4_all = v4.clone();
    v4.retain(|net| {
        !v4_all
            .iter()
            .any(|other| other != net && other.contains(net))
    });
    v6.sort_by_key(|n| (u128::from(n.network()), n.prefix_len()));
    v6.dedup();
    let kept: Vec<ipnet::Ipv6Net> = v6
        .iter()
        .copied()
        .filter(|net| !v6.iter().any(|other| other != net && other.contains(net)))
        .collect();
    (v4, kept)
}

/// Expand bypass-port ranges into `(protocol, port)` entries for the
/// enabled protocols, upstream `compilePortPolicy` semantics. Errors
/// past the 4096-entry map capacity instead of silently truncating.
pub(crate) fn compile_port_entries(
    ranges: &[EbpfPortRange],
    enable_tcp: bool,
    enable_udp: bool,
) -> Result<Vec<(u8, u16)>, String> {
    const CAPACITY: usize = 4096;
    let mut entries = Vec::new();
    for range in ranges {
        if range.start == 0 || range.start > range.end {
            return Err(format!(
                "invalid eBPF port bypass range {}:{}",
                range.start, range.end
            ));
        }
        for port in range.start..=range.end {
            if enable_tcp {
                entries.push((PROTO_TCP, port));
            }
            if enable_udp {
                entries.push((PROTO_UDP, port));
            }
            if entries.len() > CAPACITY {
                return Err(format!(
                    "eBPF port bypass policy exceeds map capacity ({CAPACITY} entries)"
                ));
            }
        }
    }
    Ok(entries)
}

/// Port-key bytes (`struct sb_ebpf_port_key` / `sb_shared_port_key`, 4 B).
pub(crate) fn port_key(protocol: u8, port: u16) -> Vec<u8> {
    let mut key = vec![protocol, 0];
    key.extend_from_slice(&port.to_ne_bytes());
    key
}

/// MAC key bytes (`struct sb_shared_mac_key`, 8 B).
pub(crate) fn mac_key(mac: [u8; 6]) -> Vec<u8> {
    let mut key = mac.to_vec();
    key.extend_from_slice(&[0, 0]);
    key
}

/// Compile the UID policy into LPM entries, upstream
/// `compileUIDPolicy`: when an include set is configured the default
/// flips to bypass and the table holds `include − exclude`; otherwise
/// the table holds `exclude` and the default is intercept. Returns
/// `(entries, default_bypass)` where each entry is
/// `(prefixlen, uid)` with the UID to be stored big-endian.
pub(crate) fn compile_uid_policy(
    include: &[EbpfUidRange],
    exclude: &[EbpfUidRange],
) -> Result<(Vec<(u32, u32)>, bool), String> {
    const MAX_ENTRIES: usize = 4096;
    for (name, ranges) in [("include_uid", include), ("exclude_uid", exclude)] {
        for range in ranges {
            if range.start > range.end {
                return Err(format!(
                    "invalid {name} range {}:{}",
                    range.start, range.end
                ));
            }
        }
    }
    let default_bypass = !include.is_empty();
    let effective = if default_bypass {
        subtract_uid_ranges(include, exclude)
    } else {
        exclude.to_vec()
    };
    let entries = decompose_uid_ranges(&effective);
    if entries.len() > MAX_ENTRIES {
        return Err(format!(
            "UID policy compiles to too many eBPF map entries: {} > {MAX_ENTRIES}",
            entries.len()
        ));
    }
    Ok((entries, default_bypass))
}

/// Decompose UID ranges into the minimal LPM prefix set (upstream
/// `compileUIDRanges`): each range is covered by aligned power-of-two
/// blocks, prefixlen = 32 − log2(block).
pub(crate) fn decompose_uid_ranges(ranges: &[EbpfUidRange]) -> Vec<(u32, u32)> {
    let mut entries: Vec<(u32, u32)> = Vec::new();
    for range in ranges {
        let mut start = u64::from(range.start);
        let end = u64::from(range.end);
        while start <= end {
            let mut block: u64 = if start == 0 {
                1 << 32
            } else {
                1 << start.trailing_zeros()
            };
            let remaining = end - start + 1;
            while block > remaining {
                block >>= 1;
            }
            let prefixlen = 32 - block.trailing_zeros();
            entries.push((prefixlen, start as u32));
            start += block;
        }
    }
    entries.sort_unstable();
    entries.dedup();
    entries
}

fn normalize_uid_ranges(ranges: &[EbpfUidRange]) -> Vec<EbpfUidRange> {
    let mut sorted = ranges.to_vec();
    sorted.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<EbpfUidRange> = Vec::new();
    for range in sorted {
        match merged.last_mut() {
            Some(last)
                if range.start <= last.end
                    || (last.end != u32::MAX && range.start == last.end + 1) =>
            {
                last.end = last.end.max(range.end);
            }
            _ => merged.push(range),
        }
    }
    merged
}

fn subtract_uid_ranges(include: &[EbpfUidRange], exclude: &[EbpfUidRange]) -> Vec<EbpfUidRange> {
    let include = normalize_uid_ranges(include);
    let exclude = normalize_uid_ranges(exclude);
    let mut result = Vec::new();
    let mut exclude_index = 0;
    for inc in include {
        let mut start = u64::from(inc.start);
        let end = u64::from(inc.end);
        while exclude_index < exclude.len() && u64::from(exclude[exclude_index].end) < start {
            exclude_index += 1;
        }
        for exc in &exclude[exclude_index..] {
            if u64::from(exc.start) > end {
                break;
            }
            if u64::from(exc.start) > start {
                result.push(EbpfUidRange {
                    start: start as u32,
                    end: exc.start - 1,
                });
            }
            if u64::from(exc.end) >= end {
                start = end + 1;
                break;
            }
            start = u64::from(exc.end) + 1;
        }
        if start <= end {
            result.push(EbpfUidRange {
                start: start as u32,
                end: end as u32,
            });
        }
    }
    result
}

/// UID LPM key bytes: prefixlen native, UID big-endian (see module doc).
pub(crate) fn uid_lpm_key(prefixlen: u32, uid: u32) -> Vec<u8> {
    let mut key = Vec::with_capacity(8);
    key.extend_from_slice(&prefixlen.to_ne_bytes());
    key.extend_from_slice(&uid.to_be_bytes());
    key
}

/// FakeIP prefix/mask byte pairs for the control structs.
pub(crate) fn fakeip4_fields(net: Option<ipnet::Ipv4Net>) -> ([u8; 4], [u8; 4]) {
    match net {
        Some(net) => (net.network().octets(), net.netmask().octets()),
        None => ([0; 4], [0; 4]),
    }
}

pub(crate) fn fakeip6_fields(net: Option<ipnet::Ipv6Net>) -> ([u8; 16], [u8; 16]) {
    match net {
        Some(net) => (net.network().octets(), net.netmask().octets()),
        None => ([0; 16], [0; 16]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn abi_struct_sizes_and_offsets_match_c() {
        // abi.h _Static_asserts.
        assert_eq!(size_of::<CgroupControl>(), 72);
        assert_eq!(offset_of!(CgroupControl, listener_port), 20);
        assert_eq!(offset_of!(CgroupControl, redirect_ipv6_prefix), 24);
        assert_eq!(offset_of!(CgroupControl, fakeip_ipv6_mask), 56);
        assert_eq!(size_of::<ListenerKey>(), 20);
        assert_eq!(size_of::<OriginalDst>(), 40);
        assert_eq!(offset_of!(OriginalDst, socket_cookie), 24);
        assert_eq!(offset_of!(OriginalDst, created_at_ns), 32);
        // shared_network.h _Static_asserts.
        assert_eq!(size_of::<SharedControl>(), 80);
        assert_eq!(offset_of!(SharedControl, token_ipv6_prefix), 20);
        assert_eq!(offset_of!(SharedControl, udp_timeout_seconds), 36);
        assert_eq!(offset_of!(SharedControl, fakeip_ipv6_mask), 64);
        assert_eq!(size_of::<SharedListenerKey>(), 40);
        assert_eq!(offset_of!(SharedListenerKey, client_port), 20);
        assert_eq!(offset_of!(SharedListenerKey, client_addr), 24);
        assert_eq!(size_of::<SharedOriginalKey>(), 44);
        assert_eq!(offset_of!(SharedOriginalKey, client_addr), 12);
        assert_eq!(offset_of!(SharedOriginalKey, original_addr), 28);
        assert_eq!(size_of::<SharedOriginalValue>(), 40);
        assert_eq!(offset_of!(SharedOriginalValue, ifindex), 20);
        assert_eq!(offset_of!(SharedOriginalValue, generation), 24);
        assert_eq!(offset_of!(SharedOriginalValue, source_mac), 32);
        assert_eq!(size_of::<SharedTokenValue>(), 40);
        assert_eq!(offset_of!(SharedTokenValue, generation), 16);
        assert_eq!(offset_of!(SharedTokenValue, last_seen_ns), 24);
        // fakeip_icmp.bpf.c _Static_asserts.
        assert_eq!(size_of::<FakeipIcmpControl>(), 44);
        assert_eq!(offset_of!(FakeipIcmpControl, fakeip_ipv6_mask), 28);
    }

    #[test]
    fn listener_key_encoding() {
        let key = ListenerKey::new(PROTO_TCP, "127.128.0.5:40000".parse().unwrap());
        let bytes = key.to_bytes();
        assert_eq!(bytes.len(), 20);
        assert_eq!(bytes[0], AF_INET);
        assert_eq!(bytes[1], PROTO_TCP);
        assert_eq!(&bytes[4..8], &[127, 128, 0, 5]);
        assert!(bytes[8..].iter().all(|b| *b == 0));
        // Mapped v6 canonicalizes to the v4 key the BPF side stores.
        let mapped = ListenerKey::new(PROTO_UDP, "[::ffff:127.128.0.5]:40000".parse().unwrap());
        assert_eq!(mapped.family, AF_INET);
        assert_eq!(&mapped.token_addr[..4], &[127, 128, 0, 5]);
    }

    #[test]
    fn original_dst_round_trip() {
        let mut value = OriginalDst {
            family: AF_INET6,
            protocol: PROTO_UDP,
            port: 53,
            socket_cookie: 42,
            ..OriginalDst::default()
        };
        value
            .addr
            .copy_from_slice(&"fd00::1".parse::<Ipv6Addr>().unwrap().octets());
        let bytes = as_bytes(&value).to_vec();
        let decoded = OriginalDst::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.destination().unwrap().to_string(), "[fd00::1]:53");
        assert_eq!(decoded.socket_cookie, 42);
        assert!(OriginalDst::from_bytes(&bytes[..10]).is_none());
    }

    #[test]
    fn uid_decomposition() {
        // Single UID: /32.
        assert_eq!(
            decompose_uid_ranges(&[EbpfUidRange {
                start: 1000,
                end: 1000
            }]),
            [(32, 1000)]
        );
        // Aligned block: 1024..=2047 is one /22 (1024 UIDs).
        assert_eq!(
            decompose_uid_ranges(&[EbpfUidRange {
                start: 1024,
                end: 2047
            }]),
            [(22, 1024)]
        );
        // Unaligned range splits into aligned blocks covering exactly.
        let entries = decompose_uid_ranges(&[EbpfUidRange {
            start: 1000,
            end: 1999,
        }]);
        let covered: u64 = entries.iter().map(|(plen, _)| 1u64 << (32 - plen)).sum();
        assert_eq!(covered, 1000);
        for (plen, uid) in &entries {
            let block = 1u64 << (32 - plen);
            assert_eq!(u64::from(*uid) % block, 0, "block must be aligned");
            assert!(u64::from(*uid) >= 1000 && u64::from(*uid) + block - 1 <= 1999);
        }
        // Whole space: one /0 entry.
        assert_eq!(
            decompose_uid_ranges(&[EbpfUidRange {
                start: 0,
                end: u32::MAX
            }]),
            [(0, 0)]
        );
        // Android user 0 app range shape.
        let entries = decompose_uid_ranges(&[EbpfUidRange {
            start: 10000,
            end: 19999,
        }]);
        let covered: u64 = entries.iter().map(|(plen, _)| 1u64 << (32 - plen)).sum();
        assert_eq!(covered, 10000);
    }

    #[test]
    fn uid_policy_include_flips_default() {
        // Exclude-only: table = exclude, default intercept.
        let (entries, default_bypass) =
            compile_uid_policy(&[], &[EbpfUidRange { start: 0, end: 999 }]).unwrap();
        assert!(!default_bypass);
        assert!(!entries.is_empty());
        // Include configured: default bypass, table = include − exclude.
        let (entries, default_bypass) = compile_uid_policy(
            &[EbpfUidRange {
                start: 10000,
                end: 19999,
            }],
            &[EbpfUidRange {
                start: 10000,
                end: 10999,
            }],
        )
        .unwrap();
        assert!(default_bypass);
        let covered: u64 = entries.iter().map(|(plen, _)| 1u64 << (32 - plen)).sum();
        assert_eq!(covered, 9000);
        // No policy at all.
        let (entries, default_bypass) = compile_uid_policy(&[], &[]).unwrap();
        assert!(entries.is_empty() && !default_bypass);
        // Invalid range errors.
        assert!(compile_uid_policy(&[EbpfUidRange { start: 5, end: 4 }], &[]).is_err());
    }

    #[test]
    fn uid_lpm_key_is_big_endian_uid() {
        let key = uid_lpm_key(32, 0x0102_0304);
        assert_eq!(&key[4..], &[1, 2, 3, 4]);
    }

    #[test]
    fn compile_prefixes_unmaps_and_dedupes() {
        let (v4, v6) = compile_prefixes(&[
            "10.0.0.0/8".parse().unwrap(),
            "10.1.0.0/16".parse().unwrap(),
            "::ffff:192.168.0.0/112".parse().unwrap(),
            "fd00::/8".parse().unwrap(),
            "fd00:1::/32".parse().unwrap(),
        ]);
        assert_eq!(v4.len(), 2);
        assert!(v4.iter().any(|n| n.to_string() == "10.0.0.0/8"));
        assert!(v4.iter().any(|n| n.to_string() == "192.168.0.0/16"));
        assert_eq!(v6.len(), 1);
    }

    #[test]
    fn port_entries_expand_and_cap() {
        let entries =
            compile_port_entries(&[EbpfPortRange { start: 22, end: 23 }], true, true).unwrap();
        assert_eq!(entries.len(), 4);
        assert!(compile_port_entries(
            &[EbpfPortRange {
                start: 1,
                end: 3000
            }],
            true,
            true
        )
        .is_err());
        assert!(compile_port_entries(&[EbpfPortRange { start: 0, end: 1 }], true, false).is_err());
    }
}
