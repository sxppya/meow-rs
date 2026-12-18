# Packaging assessment (sxppya fork, P4-3)

How the fork's two device artifacts are produced, what they link
against, and how big they are. Build entry point:
`.github/workflows/sxppya-build.yml` (manual dispatch, or push to
`sxppya-compat` / `p4-*`). Device install + verification:
`docs/device-regression.md`.

## What upstream already ships

`.github/workflows/build.yml` (shared by release/alpha) builds a
12-target matrix with `cargo-zigbuild` (zig 0.13.0, cargo-zigbuild
0.23.2, rust channel pinned by `rust-toolchain.toml`, currently
1.100.1). Relevant legs:

- `aarch64-unknown-linux-musl` — fully static, also packaged as
  OpenWrt `.ipk`/`.apk` for `aarch64_generic`, `aarch64_cortex-a53`,
  `aarch64_cortex-a72`, `aarch64_cortex-a76` via
  `openwrt/build-ipk.sh` (installs `/usr/bin/meow` + init + config).
- No Android target anywhere in the matrix.

So the OpenWrt side only needed a Nikki-layout package
(`packaging/openwrt/`, `/usr/libexec/mihomo`) and a fork workflow
that builds without cutting a release; the Android side is new.

## Android arm64 (`aarch64-linux-android`) — BoxProxy core slot

Linkage: **dynamic against bionic** (`libc.so`, `libdl.so`, `libm.so`
from `/system/lib64`), everything else static — BoringSSL (boring +
quiche share one vendored copy), zstd, SQLite (logbook), lwIP.
That is the normal shape for a native Android executable and matches
how the slot is used (root-launched bare binary, not an APK `.so`).

C-dependency difficulty, in order:

1. **boring-sys** is the hard one. It requires `ANDROID_NDK_HOME`,
   drives BoringSSL's CMake with the NDK toolchain file, and defines
   `ANDROID_STL=c++_shared`. `libc++_shared.so` is *not* an Android
   system library — a binary that `DT_NEEDED`s it will not start as
   a bare core. The workflow therefore adds
   `RUSTFLAGS=-C link-arg=-static-libstdc++` so the final clang link
   pulls `libc++_static.a`, then verifies with `llvm-readelf -d`:
   if `libc++_shared` still appears, the job bundles the `.so` next
   to the binary and warns (usable only with `LD_LIBRARY_PATH`, not
   a drop-in core) instead of silently shipping a broken artifact.
2. **quiche** builds its C parts with `cc` and reuses boring's
   BoringSSL (`boringssl-boring-crate`), so it follows boring-sys;
   no second crypto build.
3. The rest (`zstd-sys`, `libsqlite3-sys`, `blake3`, lwIP) are plain
   `cc` builds; they only need `CC_/CXX_/AR_aarch64_linux_android`
   pointed at the NDK's versioned clang drivers (API 24 in the
   workflow — far below the Android 17 target device).
4. `mimalloc` is opt-in on Android (`alloc-mimalloc` feature) and
   stays off; bionic's allocator is used. `external-ui-download`
   is compile-time disabled on Android upstream, so the dashboard
   must already exist in the config dir (it does under BoxProxy).

Local cross-compile on the dev VM was **not** attempted for this
assessment (see the P4-3 report); the workflow is the build path of
record and its first run is the real test of the NDK/boring-sys
combination. Expected size: same order as the aarch64-musl full
build below (bionic dynamic saves the musl libc, static libc++ adds
some back) — treat 12–14 MiB as an estimate until the first
artifact lands, not a measurement.

Fallback if the bionic build proves troublesome: the static
aarch64-musl binary also executes on the Android kernel as root.
Its risk is name resolution outside meow's own DNS (musl reads
`/etc/resolv.conf`, which Android does not provide the usual way);
meow resolves through its in-tree DNS, but any std
`ToSocketAddrs` path would be exposed. Prefer the bionic build.

## OpenWrt aarch64 musl — Nikki core slot

Fully static (`file` should report `statically linked`), no runtime
dependencies, runs on the AX6000's musl userland regardless of its
libc version. Produced exactly like upstream's leg (zigbuild), then
packaged three ways in one artifact: bare binary
(`meow-openwrt-aarch64-musl`, the recommended overwrite payload),
upstream `meow_*.ipk` (`/usr/bin/meow` layout), and fork
`meow-nikki-core_*.ipk` (`/usr/libexec/mihomo` layout — read
`packaging/openwrt/README.md` before installing that one).

## Size: profile inventory and numbers

Workspace `[profile.release]` is already size-tuned; do not change
it for the fork:

```toml
lto = true            # fat LTO
strip = true
codegen-units = 1
panic = "abort"
opt-level = "z"
# per-package opt-level = 3 exemptions: smoltcp, quiche, shadowsocks
```

Plus `.cargo/config.toml` suppresses C unwind tables for the musl
triples (the workflow mirrors that for the Android triple via env).

Recorded upstream measurements (`docs/benchmarks/binary-size.md`,
stripped, full/default feature set unless noted):

| Target | Size | When |
|---|---:|---|
| aarch64-musl, full | 12,469,280 B (~11.89 MiB) | 2026-10-28 |
| x86_64-musl, full | 15,080,984 B (~14.38 MiB) | 2026-10-28 |
| aarch64-musl, minimal | 8,213,192 B (~7.83 MiB) | 2026-11-22 |

These predate the fork's smart + ebpf ports (aya, LightGBM
inference, BPF objects), so current artifacts will be somewhat
larger; the workflow summary prints exact bytes + sha256 per build.
No local x86_64 release build was run for P4-3 (see report), so
there is no fork-local size number yet — first workflow run
provides it.

liuran001 comparison: the Android arm64 core size could not be
confirmed from its GitHub release assets during this assessment.
Ground truth is on the device: `ls -l` the running core before
swapping (step 0 of `docs/device-regression.md` records it).
Expect meow to be smaller than a Go mihomo build of comparable
feature set, but do not quote a ratio until both numbers exist.

### Recommendations (not applied)

- Keep `opt-level = "z"`. If small-packet throughput on the router
  disappoints, `CARGO_PROFILE_RELEASE_OPT_LEVEL=s` in the workflow
  env is the one-knob experiment (upstream measured −17% 4 KB
  throughput for `z` vs `3`; `s` is the documented middle ground).
  No profile edit needed.
- The big size lever is the feature set, not the profile: full vs
  minimal is ~4 MiB. The user's config needs `full`-only pieces
  (smart/ebpf listeners, dns-encrypted, sniffer-adjacent code), but
  a trimmed set could drop server inbounds and extras the config
  never uses. Candidate for the workflow's `features` input
  (validate with `-t` + the regression checklist before trusting):
  `ss,ss-obfs,trojan,vless,vless-vision,vless-encryption,vmess,snell,hysteria2,anytls,ech-tls-tunnel,mux,dns-server,dns-encrypted,dns-doh-h2,dns-quic,listener-http,listener-socks5,listener-tproxy,listener-mixed,listener-ebpf,api-tls,public-suffix`
  (drops wireguard/masque/kcptun, ss plugin transports beyond obfs,
  TUN + server inbounds, logbook/traffic-ledger, external-ui
  download). Savings unmeasured.
- No UPX: Android exec/SELinux and OpenWrt overlay semantics make
  self-extracting binaries a liability for ~zero benefit at these
  sizes.
- `panic = "abort"` stays: a panic kills the core instead of
  unwinding. On device that means BoxProxy/Nikki restart behaviour
  is the recovery path — the regression checklist watches for
  unexplained restarts for exactly this reason.
