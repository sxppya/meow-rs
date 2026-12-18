# OpenWrt packaging (sxppya)

Two ipk layouts exist for the same static aarch64-musl binary:

| Package | Script | Installs | Use |
|---|---|---|---|
| `meow` (upstream) | `openwrt/build-ipk.sh meow` | `/usr/bin/meow` + init + `/etc/meow/config.yaml` | Standalone meow service, no Nikki |
| `meow-nikki-core` (fork) | `packaging/openwrt/build-nikki-ipk.sh` | `/usr/libexec/mihomo` only | Nikki core slot on the AX6000 |

## AX6000: overwrite first, ipk second

The recommended swap on the AX6000 is **not** an ipk install: stop
Nikki, back up `/usr/libexec/mihomo`, copy the bare
`meow-openwrt-aarch64-musl` artifact over it, `chmod 755`, start
Nikki (full steps and rollback in `docs/device-regression.md`).
Reasons:

- If Nikki's package owns `/usr/libexec/mihomo`, opkg refuses the
  `meow-nikki-core` file conflict; `--force-overwrite` makes opkg's
  database lie, and the next Nikki upgrade silently restores the
  liuran001 core.
- Rollback is one `cp` of the backup, with no package state to undo.
- The bare binary is also what the Android side uses, so one artifact
  shape covers both devices.

Use `meow-nikki-core_*.ipk` only where nothing owns
`/usr/libexec/mihomo` (e.g. a firmware image built without a bundled
core), and remember removing it deletes the core file.

Architecture label: AX6000 (MT7986) is `aarch64_cortex-a53`. The
binary is fully static musl, so the label only gates opkg; the same
binary serves `aarch64_generic`/`aarch64_cortex-a72` images by
rebuilding the ipk with a different `--arch`.
