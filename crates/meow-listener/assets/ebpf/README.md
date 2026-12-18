# Vendored eBPF objects (GPL-3.0)

The precompiled BPF objects in this directory and the C sources under
`native/` are vendored verbatim from
[liuran001/mihomo](https://github.com/liuran001/mihomo) at commit
`319c9cd` (`common/ebpf/internal/bpfgen/*.o` and `common/ebpf/native/*`),
which in turn derives from sing-box's eBPF inbound. They are licensed
GPL-3.0-or-later (see the SPDX headers in the C sources); the objects
carry a `GPL` license section. The Rust userspace in
`crates/meow-listener/src/ebpf/` is an independent reimplementation of
the Go userspace (`common/ebpf`, `listener/sing_ebpf`) against the ABI
in `native/abi.h` / `native/shared_network.h`.

Vendored here (only the data planes this port implements):

| object | source | plane |
| --- | --- | --- |
| `cgroup_bpf{el,eb}.o` | `native/cgroup.bpf.c` | local cgroup connect/sendmsg/recvmsg |
| `shared_network_bpf{el,eb}.o` | `native/shared_network.bpf.c` | shared packet-rewrite classifier |
| `fakeip_icmp_bpf{el,eb}.o` | `native/fakeip_icmp.bpf.c` | FakeIP ICMP echo reply classifier |

Not vendored: `tc_bpf{el,eb}.o` (local TC data plane) and
`cgroup_coarse_bpf{el,eb}.o` (coarse-time cgroup variant) — see
`src/ebpf/mod.rs` for what is and is not ported.

`_bpfel` is little-endian BPF, `_bpfeb` big-endian; the loader embeds
the one matching the target's endianness.

## Rebuilding the objects

Upstream builds with Android NDK r29 Clang 21 via `bpf2go`
(`common/ebpf/Makefile` + `generate.go`). The equivalent direct clang
invocation per object (from `common/ebpf/`):

```sh
clang -target bpfel -mcpu=v1 -O2 -g0 -ffreestanding \
  -mllvm -disable-block-placement -mllvm -disable-branch-fold \
  -nostdinc -Inative \
  -isystem "$(clang -print-resource-dir)/include" \
  -isystem "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include" \
  -isystem "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include/aarch64-linux-android" \
  -c native/cgroup.bpf.c -o cgroup_bpfel.o
# repeat with -target bpfeb for the big-endian object, and for
# shared_network.bpf.c / fakeip_icmp.bpf.c; then strip BTF:
llvm-objcopy --remove-section=.BTF --remove-section=.BTF.ext cgroup_bpfel.o
```

Notes for whoever re-vendors:

- Map definitions in the objects are placeholders (`max_entries = 1`,
  some types nominal). The Rust loader patches the `maps` section's
  `bpf_map_def` array in memory before handing the object to aya
  (`src/ebpf/elf_patch.rs`), mirroring upstream's cilium/ebpf map-spec
  overrides.
- Section names such as `cgroup/connect4_cookie` are rewritten in
  memory to the `cgroup/connect4/cookie` form aya's section parser
  accepts (same length, one byte changed).
