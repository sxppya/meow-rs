# eBPF listener port (liuran001 → meow-rs)

`listeners: - type: ebpf` is a port of liuran001/mihomo's `ebpf-in`
inbound (GPL-3.0; ported files carry the notice). Config semantics mirror
`listener/config/ebpf.go` + `listener/sing_ebpf/{config,legacy_options,
bypass_scope}.go`; the data plane reuses liuran001's precompiled BPF
objects with a rewritten Rust userspace (`crates/meow-listener/src/ebpf/`).

## Why reuse the `.o` files

The BPF C programs (`common/ebpf/native/*.bpf.c` upstream) encode years of
verifier/kernel-quirk workarounds. They compile with `-g0 -mcpu=v1`, carry
no BTF/CO-RE, and take all configuration through ARRAY control maps — so a
userspace rewrite can drive them unchanged. Sources and objects are
vendored under `crates/meow-listener/assets/ebpf/` (see its README for the
upstream commit and rebuild command). Only the objects this port loads are
vendored: `cgroup`, `shared_network`, `fakeip_icmp` (both endiannesses).
`tc` (socket_assign / local TC, isolated-netns machinery) is deliberately
not ported.

## Loader: aya, with two in-memory ELF patches

aya (pure Rust, no libbpf C dependency — cross-compiles cleanly for
Android/OpenWrt, MIT/Apache-2.0) loads the objects after two patches,
both unit-tested:

1. **Section names.** Upstream sections like `cgroup/connect4_cookie_tcp`
   are not names aya-obj recognizes; `cgroup/connect4/cookie_tcp` is, and
   the rename is length-preserving (underscore → slash), so the ELF string
   table is patched in place. `classifier/*` needs no rename.
2. **Map definitions.** The objects' classic `maps` section carries
   placeholder `max_entries=1` and placeholder types; upstream Go
   overrides specs before load, aya has no equivalent API. The loader
   parses the symbol table, finds each `bpf_map_def` (20 bytes) in the
   `maps` section, and rewrites type/max_entries/flags to the runtime
   values from upstream `cgroup_maps.go` / shared-network equivalents.

Cross-object shared maps (self-bypass cookie table) are handled inside
one `Ebpf` object per data plane; pinning to bpffs is not required by the
data plane itself.

## Data planes

### local (default `data-plane: cgroup`)

Programs: `connect4/6` (+ mapped-only v6 variants), `sendmsg4/6`,
`recvmsg4/6`, optional `sock_release`. Attached to the cgroup v2 root (or
`local.cgroup-path`). Interception rewrites the destination to a **token
address** (IPv4 `127.128.0.0/9`, fallback `127.64.0.0/10`; IPv6
`fd53:696e:672d:626f::/64`) plus the internal listener's random port; the
original destination is stored in `cgroup_tcp_redirect` /
`cgroup_udp_redirect` keyed by listener key, and recovered userspace-side
on accept (TCP, delete-on-take) or per datagram via pktinfo (UDP).
Policy order inside BPF: self-cookie bypass → fake-IP / `bypass-exclude`
force-intercept → bypass-port → UID policy (LPM over UID ranges; include
list ⇒ default bypass) → safety/host bypass → private-address / bypass
CIDR LPM → token redirect. DNS port 53 follows `dns-mode`
(hijack / respect_policy / off); hijacked queries relay to meow's own DNS
listener and replies are spoofed from the original server address.

`bypass-rule-set` tags resolve to ipcidr rule-providers; their prefixes
(`RuleSet::ip_prefixes`) fill the bypass LPM tries. A tag naming an
undefined provider is a config error; a non-ipcidr provider contributes
nothing (upstream parity).

Self-bypass is by socket cookie (`SO_COOKIE` → `cgroup_socket_bypass`).
Internal listener sockets register themselves. **Known gap:** upstream
also registers every outbound dial socket (cgroup sock_create program or a
dialer protect callback); meow has no single outbound-socket hook yet, so
until one lands, outbound connections from the meow process itself can be
re-intercepted on hosts where the cgroup root attach covers them. This is
the top follow-up before device use.

Android netd placeholder takeover (Android 15 single-program hooks) is
**not ported yet** — on such devices the cgroup attach will fail loudly.
`include-package`/`exclude-package`/`include-android-user` parse and
validate (Android-only) but UID resolution from PackageManager is not
implemented; use explicit `include-uid`/`exclude-uid` meanwhile.

### shared (default `data-plane: packet_rewrite`)

`classifier/ingress` + `classifier/egress` on each `shared.interface`
(clsact; TCX ordering not ported). Ingress applies source policy
(exclude MAC/CIDR wins; include MAC *or* CIDR selects; none ⇒ all),
bypass-port/private/CIDR, DNS mode, then rewrites destination to a token
and records bidirectional flow entries; egress rewrites replies back and
drops token leakage. Userspace recovers the original destination from
`shared_flow_by_token`. `allow-default-upstream: false` (default) skips
an interface that is currently the default upstream. `route_localnet` is
enabled per interface (best effort, warned on failure).

### Not ported

- `shared.data-plane: socket_assign` and `local.data-plane: tc`
  (isolated netns + veth delivery): config parses, startup returns an
  explicit "not ported" error — never a silent fallback.
- `fakeip-icmp: reply`: object vendored; attach path is best-effort.
- Policy hot-reload transactions, interface hotplug reconciliation,
  sock_release ringbuf cleanup (LRU fallback), bypass-rule-set refresh on
  provider update (prefixes snapshot at startup).

## Verification status

Config layer: unit tests + full user-shaped config `-t`. Loader patches
and ABI layouts: unit tests. **Runtime BPF behaviour is unverified** — the
development VM blocks the `bpf()` syscall (seccomp EPERM), so program
load/attach, token redirect, DNS hijack and shared rewrite all need
device/router verification (BoxProxy on Android, Nikki on OpenWrt)
before this can be called working. Startup failures are loud and name
the missing privilege/capability; the listener never degrades to
unproxied traffic silently.
