#!/usr/bin/env bash
# Assemble a Nikki-core .ipk: a single static binary installed at
# /usr/libexec/mihomo, the slot Nikki launches on the AX6000.
#
# This is the ALTERNATIVE to overwriting /usr/libexec/mihomo by hand
# (the recommended route — see README.md in this directory and
# docs/device-regression.md). If Nikki's own package owns that path,
# opkg refuses the file conflict unless forced; forcing it makes
# opkg's database disagree with reality and a later Nikki upgrade
# silently restores the liuran001 core. Prefer the manual overwrite
# with a backup; use this ipk only on a system where nothing owns
# /usr/libexec/mihomo.
#
# Usage:
#   build-nikki-ipk.sh --binary <path> --version <ver> \
#       [--arch <openwrt-arch>] [--outdir <dir>]
#
# Example:
#   build-nikki-ipk.sh \
#       --binary target/aarch64-unknown-linux-musl/release/meow \
#       --version 0.32.0-sxppya1234567-1 --arch aarch64_cortex-a53 \
#       --outdir dist

set -euo pipefail

binary="" version="" arch="aarch64_cortex-a53" outdir="."
while [ $# -gt 0 ]; do
    case "$1" in
        --binary)  binary="$2"; shift 2 ;;
        --version) version="$2"; shift 2 ;;
        --arch)    arch="$2"; shift 2 ;;
        --outdir)  outdir="$2"; shift 2 ;;
        *) echo "unknown option: $1" >&2; exit 1 ;;
    esac
done
[ -n "$binary" ] && [ -n "$version" ] || {
    echo "usage: $0 --binary <path> --version <ver> [--arch <arch>] [--outdir <dir>]" >&2
    exit 1
}
[ -f "$binary" ] || { echo "binary not found: $binary" >&2; exit 1; }

# Same tar rules as openwrt/build-ipk.sh: ustar format is mandatory
# (bsdtar's pax default makes opkg install an empty package), root
# ownership, and opkg expects the member order debian-binary,
# control.tar.gz, data.tar.gz.
if tar --version 2>/dev/null | grep -q "GNU tar"; then
    TAR_OWNER=(--format=ustar --owner=0 --group=0 --numeric-owner)
else
    TAR_OWNER=(--format=ustar --uid 0 --gid 0 --numeric-owner)
fi

staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT
mkdir -p "$staging/control" "$staging/data/usr/libexec"

install -m 755 "$binary" "$staging/data/usr/libexec/mihomo"
installed_size=$(wc -c < "$staging/data/usr/libexec/mihomo")

cat > "$staging/control/control" <<EOF
Package: meow-nikki-core
Version: ${version}
Depends: libc
Section: net
Architecture: ${arch}
Installed-Size: ${installed_size}
Maintainer: sxppya <sxppya@users.noreply.github.com>
Description:  meow-rs (Rust mihomo reimplementation, sxppya fork with
  smart group + ebpf-in port) installed as the Nikki core at
  /usr/libexec/mihomo. Static musl binary; no init script, no config —
  Nikki owns both. Removing this package removes the core file.
EOF

# Deliberately no auto-restart: swapping the core under a running
# Nikki is the operator's call (docs/device-regression.md).
cat > "$staging/control/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
chmod 755 /usr/libexec/mihomo
echo "meow-nikki-core installed. Restart Nikki to use it:"
echo "  /etc/init.d/nikki restart"
exit 0
EOF

cat > "$staging/control/prerm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
echo "WARNING: removing meow-nikki-core deletes /usr/libexec/mihomo;"
echo "Nikki will have no core until another one is installed."
exit 0
EOF

chmod 755 "$staging/control/postinst" "$staging/control/prerm"

printf '2.0\n' > "$staging/debian-binary"
tar -C "$staging/control" "${TAR_OWNER[@]}" -czf "$staging/control.tar.gz" .
tar -C "$staging/data" "${TAR_OWNER[@]}" -czf "$staging/data.tar.gz" .

mkdir -p "$outdir"
out="${outdir}/meow-nikki-core_${version}_${arch}.ipk"
tar -C "$staging" "${TAR_OWNER[@]}" -czf "$out" \
    ./debian-binary ./control.tar.gz ./data.tar.gz
echo "built ${out}"
