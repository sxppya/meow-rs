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

Self-bypass is by socket cookie (`SO_COOKIE` → `cgroup_socket_bypass`,
value `SB_EBPF_SOCKET_METADATA_SELF_BYPASS`). Internal listener and DNS
relay sockets register themselves, and so does every outbound socket
meow opens through the `meow-common` dialer — the port of upstream's
dialer protect callback (`component/dialer/socket_protect.go` +
`common/ebpf/self_bypass.go` `RegisterSocket`, GPL-3.0):

- **Registry.** `meow_common::register_self_bypass_hook` is a
  process-wide multi-owner registry (one owner per local-scope ebpf
  listener; duplicate registrations each run; dropping the guard
  unregisters idempotently). With no hook registered it is one relaxed
  atomic load and the dialer keeps its plain-Tokio fast path.
- **Registration order.** The listener registers its hook *before*
  the cgroup programs attach, mirroring upstream's prepare-then-attach.
  The bypass map only exists once the backend loads its object, so
  dials in the startup window queue their cookies in the registration
  and flush into the real map on activation — no outbound socket is
  captured unregistered. Stopping the listener unregisters the hook
  before the map closes.
- **Dialer coverage.** `connect_tcp` / `connect_tcp_host` /
  `bind_udp` / `bind_udp_for_peer` offer the fd to every hook before
  `connect()` / `bind()` (on Linux this forces the socket2 path; on
  Android the hook runs in the protected path, or a dedicated socket2
  path when no VPN protector is installed). That covers proxy adapter
  dials (all protocols, incl. QUIC/Hysteria2/MASQUE/TrustTunnel UDP,
  WireGuard, Shadowsocks UDP, AnyTLS via its TCP-dialer bridge),
  DIRECT, DNS upstreams (UDP/TCP/DoH/DoT via the socket factory, DoQ
  via `bind_udp_for_peer`, plus the loopback-upstream bind that
  bypasses the factory), provider/subscription/geodata/external-UI
  fetches (`internal_http` over `connect_tcp_host`), health checks
  (they dial through the adapters), and NTP (dialer UDP). Hook
  failure fails the dial closed, like upstream's control-chain error;
  all hooks run even if one fails (upstream `errors.Join`).
- **Cleanup.** The `sock_release` program deletes the bypass entry
  when the socket dies; it is attached best-effort regardless of
  `enable_udp` (outbound TCP sockets register cookies too). If the
  attach is rejected, entries age out of the LRU map (32768 entries)
  — upstream's `lru_fallback` mode. Cookies are unique per socket
  and duplicate registration is an idempotent map update, so no
  reference counting is needed. The startup log names the active
  cleanup mode.

Differences from upstream: no cgroup sock_create auto-marking mode
(upstream's exclusive-cgroup fast path) — userspace registration is
always used, which upstream also supports as its fallback; the
bypass map is per-backend inside the cgroup object rather than a
standalone shared map, so multi-instance means one hook (and map)
per listener instead of one shared map.

Residual gaps: sockets created outside the dialer are not covered —
libc `getaddrinfo` when no host-resolver hook is installed (desktop
with `dns.enable: false`; with DNS enabled or on Android the resolver
hook routes lookups through meow's own covered DNS sockets), the
vendored anytls *server*'s direct target dials (test/fork artifact;
the shipped anytls inbound routes through the tunnel), external
SIP003 plugin processes (their sockets are another process's; the
loopback hop to them is covered), and UDP listener reply sockets
(DNS server, SOCKS5 UDP relay, WireGuard/shadowsocks inbounds) bound
before the ebpf listener starts — their replies to LAN clients are
covered by the private/host bypass policy, but a public-IP UDP
client with `bypass-private-address: false` could still see replies
captured. `local.exclude-uid` for the meow process UID remains
available as a belt-and-braces exclusion.

### Android: netd placeholder takeover

Ported from upstream `common/ebpf/{cgroup_netd.go,cgroup_attachment.go,
loader.go}` into `crates/meow-listener/src/ebpf/netd.rs` (raw `bpf(2)`
against the aya-loaded program fds; aya's cgroup attach cannot express
query/replace).

**The mechanism.** Android 15+ (API 35) netd attaches a pass-through
program (`return BPF_ALLOW`) to every socket-address hook
(connect4/6, sendmsg4/6, recvmsg4/6) of the cgroup v2 root with an
*unflagged* `BPF_PROG_ATTACH`. Each hook is then in single-program
mode: the kernel rejects every multi-program attachment on it and in
every descendant cgroup — `BPF_LINK_CREATE` included — with `EPERM`.
The placeholder only reserves the hook for the system, so the one way
to intercept is to *replace* it. Replacement must preserve
single-program mode: netd re-attaches unflagged when it restarts and
aborts if `BPF_PROG_QUERY` does not report exactly one program, so
converting the hook to multi-program (or leaving it empty) would break
netd on its next restart. The backend therefore swaps the owner for
its own program with the hook's own flags (0 or
`BPF_F_ALLOW_OVERRIDE`), holds the displaced placeholder open, and
swaps it back on detach. `sock_release` is never taken over — netd's
program there does real traffic-accounting cleanup; that hook simply
stays unavailable (best-effort warning, LRU ageing covers cleanup).

**Trigger: no version check.** Upstream never reads the Android
version/API level. The takeover is decided purely by attach failure
plus owner inspection, per hook, in this order:

1. `BPF_LINK_CREATE` (inherently multi-program). Success ⇒
   `link_create` — the normal Linux/OpenWrt path.
2. On a link-unavailable error (`EINVAL/ENOSYS/ENOTSUP/EOPNOTSUPP/
   EPERM/EACCES/ENOTSUPP`): legacy `BPF_PROG_ATTACH|BPF_F_ALLOW_MULTI`.
   Success ⇒ `legacy_multi`.
3. On a multi-unavailable error (`EINVAL/EPERM/ENOTSUP/EOPNOTSUPP/
   ENOTSUPP` — netd's shape is `EPERM`): query the hook's owners
   (twice; act only on a stable view). Exactly one owner, on a
   takeable hook, in single-program mode (query flags without
   `BPF_F_ALLOW_MULTI`), is displaceable iff it is provably a
   pass-through: its translated instructions (read via
   `BPF_OBJ_GET_INFO_BY_FD`, ≤ 8) reduce to straight-line register
   moves ending in `exit` with r0 = 1. Only when the kernel withholds
   the instructions is identity accepted instead — the owner must be
   a program Android's loaders pinned (`prog_*` under
   `/sys/fs/bpf/netd_shared`, `/sys/fs/bpf/netd_readonly`, or
   `/sys/fs/bpf`; AOSP pins are `prog_netd_<hook>_…`). Vendor/ROM
   program names and BTF are deliberately not trusted. Replacement ⇒
   `legacy_netd_replace`, logged per program plus one warning naming
   every taken-over hook and displaced program, handed back on stop.
4. Any other owner (does real work, unverifiable and unpinned,
   several owners, multi-program hook) is **kept**: startup fails
   loudly with `refusing to replace existing cgroup program owner(s)
   on cgroup/<hook>: <names>` plus the keep-reason. There is no
   fallback to unproxied traffic.
5. Empty or unqueryable hook (pre-`BPF_PROG_QUERY` kernels): the
   historical unflagged attach ⇒ `legacy_exclusive`.

Restore on detach mirrors upstream: swap back atomically if ours is
still the sole owner, attach to an empty hook, leave a different
owner (e.g. netd's after a netd restart) alone, two-step
detach+attach when the hook cannot be queried. A failed restore is
warned, never swallowed.

**Stale leftovers.** Before attaching, the backend takes an exclusive
`flock` on the cgroup directory (a second live instance fails loudly;
upstream's multi-instance slots are not ported) and reclaims
`sb_ebpf_*`/`sing_ebpf_*` programs a previous run left behind. A stale
sole owner on a takeable hook on a netd device
(`/sys/fs/bpf/netd_shared` present — the only filesystem probe, and it
gates only this restore, never the takeover) is swapped for netd's
pinned placeholder, or an equivalent loaded `return 1`
(`sb_hook_allow`) when no pin is at hand, instead of emptying the
hook; the normal attach then displaces it. Without this, a crashed
backend would leave the hook multi-program-able and a restarting
netd would abort.

**Attach target.** `local.cgroup-path` unset ⇒ the visible cgroup v2
root from `/proc/self/mountinfo` (upstream `DetectCgroup2Root`), so
the netd hierarchy is found wherever the ROM mounted it.

**UID policy on Android.** The UID LPM map is filled exactly as on
Linux (`include-uid`/`exclude-uid` ranges; include list ⇒ default
bypass). `include-android-user: [n]` expands to
`n*100000 ..= n*100000+99999`. `include-package`/`exclude-package`
remain a start error: upstream resolves them through the host app's
PackageManager over JNI (sing-tun `GetPackageManager`, injected by
the Android app embedding the core), which a standalone Rust binary
does not have — there is no PackageManager to ask from a root shell
process, and scraping `/data/system/packages.xml` was not upstream
behaviour. Resolve on device (`cmd package list packages -U <pkg>`)
and use `include-uid`/`exclude-uid`. Note a package UID is
per-user: secondary users are `user*100000 + appId`.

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
  sock_release ringbuf notifications (the release program itself is
  attached for bypass/UDP-state cleanup; only the ringbuf event
  consumer is missing), bypass-rule-set refresh on provider update
  (prefixes snapshot at startup), cgroup sock_create auto-marking
  for self-bypass (userspace registration instead, see above).

## Verification status

Config layer: unit tests + full user-shaped config `-t`. Loader patches,
ABI layouts, pass-through instruction judgement, attach error
classification, hook mapping and mountinfo parsing: unit tests.
Self-bypass registry, pending-cookie queue/flush, and dialer hook
invocation (incl. fail-closed): unit tests against real loopback
sockets. **Runtime BPF behaviour is unverified** — the development VM
blocks the `bpf()` syscall (seccomp EPERM) and there is no Android
device here, so program load/attach, netd takeover, token redirect,
DNS hijack, shared rewrite and outbound-dial non-looping all need
device/router verification (Android phone, Nikki on OpenWrt) before
this can be called working. Startup failures are loud and name the
missing privilege/capability or the hook owner that was kept; the
listener never degrades to unproxied traffic silently — if attach
fails, the listener does not start.

### On-device failure shapes and what to report

Run with `log-level: info` (attach modes and the takeover warning are
info/warn; `debug` adds nothing BPF-specific today). Expected on an
Android 15+ phone, per local program:

```
ebpf local: sb_ebpf_conn4_cookie attached to cgroup/connect4 via legacy_netd_replace
…
ebpf local: cgroup hooks held exclusively by another program were taken over
  and are handed back when this listener stops: cgroup/connect4 (…), …
ebpf local: sock_release hook unavailable (…refusing to replace…);
  self-bypass and UDP redirect entries will age out through the LRU
  maps   ← expected, harmless
```

Failure shapes, all fatal to listener startup (no silent bypass):

- `attach cgroup BPF program sb_ebpf_conn4_cookie (cgroup/connect4)
  to <path>: refusing to replace existing cgroup program owner(s) on
  cgroup/connect4: <name>: the program on this hook does more than
  allow, so it is kept (…)` — the owner is not a placeholder (vendor
  ROM doing real work, or another proxy core). Report the owner name
  and the parenthetical.
- Same refusal with `the kernel withholds the instructions … and it
  is not Android netd's pinned program` — instructions unreadable and
  no matching pin; report `ls -l /sys/fs/bpf/netd_shared
  /sys/fs/bpf/netd_readonly` from a root shell.
- `BPF_LINK_CREATE: …; legacy multi attach: …` with `EPERM`/
  `Permission denied` on every hook and no refusal line — usually
  SELinux/capability, not netd: the process needs root (or
  CAP_BPF+CAP_NET_ADMIN) in a context allowed `bpf()`; report
  `id`, `getenforce`, and whether the same binary works with SELinux
  permissive.
- `the exclusive lock on <path> is already held` — another meow
  instance (or a wedged earlier close) owns the cgroup.
- Attach succeeds but no traffic is intercepted: check the per-program
  `via …` lines first (all six hooks present?), then
  `bpftool prog show` / `bpftool cgroup tree` (root shell) to see
  whose programs sit on the hooks, and `logcat -s netd` around
  listener start/stop for netd aborts. Report those plus
  `getprop ro.build.version.release`, `getprop ro.build.version.sdk`,
  `uname -r`, and the full meow startup log from `ebpf listener …
  started` backwards.
