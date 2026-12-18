//! Embedded vendored objects and their runtime map-spec tables
//! (capacities mirror upstream `cgroup_maps.go` /
//! `shared_network_backend.go`; `state-capacity` overrides the flow-map
//! sizes the same way `inbound.go` does).

use super::elf_patch::{array, hash, lpm_trie, lru_hash, percpu_array, ringbuf, MapSpec};

#[cfg(target_endian = "little")]
pub(crate) const CGROUP_OBJECT: &[u8] = include_bytes!("../../assets/ebpf/cgroup_bpfel.o");
#[cfg(target_endian = "big")]
pub(crate) const CGROUP_OBJECT: &[u8] = include_bytes!("../../assets/ebpf/cgroup_bpfeb.o");

#[cfg(target_endian = "little")]
pub(crate) const SHARED_OBJECT: &[u8] = include_bytes!("../../assets/ebpf/shared_network_bpfel.o");
#[cfg(target_endian = "big")]
pub(crate) const SHARED_OBJECT: &[u8] = include_bytes!("../../assets/ebpf/shared_network_bpfeb.o");

#[cfg(target_endian = "little")]
pub(crate) const FAKEIP_ICMP_OBJECT: &[u8] =
    include_bytes!("../../assets/ebpf/fakeip_icmp_bpfel.o");
#[cfg(target_endian = "big")]
pub(crate) const FAKEIP_ICMP_OBJECT: &[u8] =
    include_bytes!("../../assets/ebpf/fakeip_icmp_bpfeb.o");

// Upstream capacity constants (cgroup_abi.go / policy.go / tc.go).
pub(crate) const TCP_REDIRECT_CAPACITY: u32 = 32768;
pub(crate) const UDP_REDIRECT_CAPACITY: u32 = 32768;
pub(crate) const UDP_PEER_CAPACITY: u32 = 16384;
pub(crate) const UDP_FLOW_CAPACITY: u32 = 16384;
pub(crate) const SOCKET_BYPASS_CAPACITY: u32 = 32768;
pub(crate) const SHARED_PROXY_CAPACITY: u32 = 32768;
pub(crate) const SHARED_BYPASS_CAPACITY: u32 = 16384;
pub(crate) const UDP_RECOVERY_CAPACITY: u32 = 8192;
pub(crate) const MAX_BYPASS_CIDR_ENTRIES: u32 = 65536;
pub(crate) const MAX_BYPASS_EXCLUDE_ENTRIES: u32 = 4096;
pub(crate) const MAX_HOST_ENTRIES: u32 = 4096;
pub(crate) const MAX_SOURCE_CIDR_ENTRIES: u32 = 4096;
pub(crate) const PORT_POLICY_CAPACITY: u32 = 4096;

/// Cgroup object map specs. Differences from upstream's table, both
/// deliberate simplifications documented in `mod.rs`:
/// - The UDP cleanup maps (`cgroup_udp_redirect`, token pair, peer) are
///   always LRU_HASH (upstream uses HASH+NO_PREALLOC when the
///   sock_release hook is available, LRU otherwise). We attach
///   sock_release best-effort but cannot know before map creation
///   whether the hook will attach, and LRU is correct either way.
/// - `cgroup_udp_release_events` stays a RINGBUF as compiled, but the
///   `sock_release_cookie` program variant is loaded (no ringbuf
///   reader); the map is created and unused.
pub(crate) fn cgroup_map_specs(
    enable_tcp: bool,
    enable_udp: bool,
    state_capacity: u32,
    uid_entries: usize,
) -> Vec<MapSpec> {
    let sized = |default: u32| {
        if state_capacity == 0 {
            default
        } else {
            state_capacity
        }
    };
    let tcp_capacity = if enable_tcp {
        sized(TCP_REDIRECT_CAPACITY)
    } else {
        1
    };
    let udp_capacity = if enable_udp {
        sized(UDP_REDIRECT_CAPACITY)
    } else {
        1
    };
    let recovery_capacity = udp_capacity.min(UDP_RECOVERY_CAPACITY);
    let peer_capacity = if enable_udp {
        sized(UDP_PEER_CAPACITY)
    } else {
        1
    };
    let flow_capacity = if enable_udp {
        sized(UDP_FLOW_CAPACITY)
    } else {
        1
    };
    let uid_capacity = u32::try_from(uid_entries).unwrap_or(u32::MAX).max(1);
    vec![
        lpm_trie("cgroup_local_force_ipv4", MAX_BYPASS_EXCLUDE_ENTRIES),
        lpm_trie("cgroup_local_force_ipv6", MAX_BYPASS_EXCLUDE_ENTRIES),
        array("cgroup_control", 1),
        lru_hash("cgroup_tcp_redirect", tcp_capacity),
        lru_hash("cgroup_udp_redirect", udp_capacity),
        lru_hash("cgroup_udp_recovery_value", recovery_capacity),
        lru_hash("cgroup_udp_recovery", recovery_capacity),
        lru_hash("cgroup_udp_token_reverse", udp_capacity),
        lru_hash("cgroup_udp_token", udp_capacity),
        lru_hash("cgroup_udp_peer", peer_capacity),
        lru_hash("cgroup_udp_flow", flow_capacity),
        lru_hash("cgroup_socket_bypass", sized(SOCKET_BYPASS_CAPACITY)),
        lpm_trie("cgroup_uid_policy", uid_capacity),
        hash("cgroup_bypass_port", PORT_POLICY_CAPACITY),
        lpm_trie("cgroup_bypass_ipv4", MAX_BYPASS_CIDR_ENTRIES),
        lpm_trie("cgroup_bypass_ipv6", MAX_BYPASS_CIDR_ENTRIES),
        hash("cgroup_host_ipv4", MAX_HOST_ENTRIES),
        hash("cgroup_host_ipv6", MAX_HOST_ENTRIES),
        percpu_array("cgroup_udp_release_stats", 1),
        ringbuf("cgroup_udp_release_events", 65536),
    ]
}

/// Shared packet-rewrite object map specs. Upstream shares the bypass
/// LPM maps with the cgroup backend when both scopes bypass the same
/// rule sets; here each scope always gets its own tables (the start
/// config already carries per-scope prefix lists), which is the
/// `OwnBypassCIDR` shape.
pub(crate) fn shared_map_specs(
    state_capacity: u32,
    include_mac_entries: usize,
    exclude_mac_entries: usize,
) -> Vec<MapSpec> {
    let proxy = if state_capacity == 0 {
        SHARED_PROXY_CAPACITY
    } else {
        state_capacity
    };
    let bypass = if state_capacity == 0 {
        SHARED_BYPASS_CAPACITY
    } else {
        state_capacity
    };
    let mac_capacity = |entries: usize| u32::try_from(entries).unwrap_or(u32::MAX).max(1);
    vec![
        lpm_trie("shared_shared_force_ipv4", MAX_BYPASS_EXCLUDE_ENTRIES),
        lpm_trie("shared_shared_force_ipv6", MAX_BYPASS_EXCLUDE_ENTRIES),
        array("shared_control", 1),
        percpu_array("shared_stats", 2),
        hash("shared_flow_by_original", proxy),
        lru_hash("shared_bypass_flow", bypass),
        hash("shared_flow_by_token", proxy),
        hash("shared_host_ipv4", MAX_HOST_ENTRIES),
        hash("shared_host_ipv6", MAX_HOST_ENTRIES),
        lpm_trie("shared_include_source_ipv4", MAX_SOURCE_CIDR_ENTRIES),
        lpm_trie("shared_include_source_ipv6", MAX_SOURCE_CIDR_ENTRIES),
        lpm_trie("shared_exclude_source_ipv4", MAX_SOURCE_CIDR_ENTRIES),
        lpm_trie("shared_exclude_source_ipv6", MAX_SOURCE_CIDR_ENTRIES),
        hash(
            "shared_include_source_mac",
            mac_capacity(include_mac_entries),
        ),
        hash(
            "shared_exclude_source_mac",
            mac_capacity(exclude_mac_entries),
        ),
        hash("shared_bypass_port", PORT_POLICY_CAPACITY),
        lpm_trie("shared_bypass_ipv4", MAX_BYPASS_CIDR_ENTRIES),
        lpm_trie("shared_bypass_ipv6", MAX_BYPASS_CIDR_ENTRIES),
        percpu_array("shared_scratch", 1),
    ]
}

pub(crate) fn fakeip_icmp_map_specs() -> Vec<MapSpec> {
    vec![
        array("fakeip_icmp_control", 1),
        percpu_array("fakeip_icmp_stats", 3),
    ]
}

#[cfg(test)]
mod tests {
    use super::super::elf_patch::prepare_object;
    use super::*;

    #[test]
    fn embedded_objects_prepare_cleanly() {
        // Every embedded object must patch against its spec table —
        // this is the vendoring-drift tripwire.
        prepare_object(CGROUP_OBJECT, &cgroup_map_specs(true, true, 0, 4)).unwrap();
        prepare_object(CGROUP_OBJECT, &cgroup_map_specs(true, false, 1024, 0)).unwrap();
        prepare_object(SHARED_OBJECT, &shared_map_specs(0, 2, 0)).unwrap();
        prepare_object(FAKEIP_ICMP_OBJECT, &fakeip_icmp_map_specs()).unwrap();
    }

    #[test]
    fn state_capacity_overrides_flow_maps() {
        let specs = cgroup_map_specs(true, true, 777, 0);
        let tcp = specs
            .iter()
            .find(|s| s.name == "cgroup_tcp_redirect")
            .unwrap();
        assert_eq!(tcp.max_entries, 777);
        let shared = shared_map_specs(555, 0, 0);
        let flow = shared
            .iter()
            .find(|s| s.name == "shared_flow_by_token")
            .unwrap();
        assert_eq!(flow.max_entries, 555);
    }
}
