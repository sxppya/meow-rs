#!/bin/sh
# Refresh /etc/meow/bypass-cidrs.txt with the mainland-China IP list
# (MetaCubeX meta-rules-dat geoip cn, IPv4+IPv6 CIDRs, one per line).
# gateway.sh folds the file into its reserved destination sets, so
# mainland destinations skip capture and keep kernel forwarding.
#
# Usage: meow-cnip-bypass [--no-reload]
# Cron example (daily 04:30): 30 4 * * * /usr/bin/meow-cnip-bypass

set -u

URL="https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.list"
OUT=/etc/meow/bypass-cidrs.txt
# Respect the meow-bypass toggle: while bypass is off (.off present, no
# active list), refresh the parked list only; never re-enable bypass.
PARKED=0
if [ -f "$OUT.off" ] && [ ! -f "$OUT" ]; then
	OUT=$OUT.off
	PARKED=1
fi
TMP=/tmp/meow-cnip-bypass.$$
PROXY=http://127.0.0.1:7890

trap 'rm -f "$TMP"' EXIT INT TERM

fetch() {
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --max-time 60 -x "$PROXY" "$URL" -o "$TMP" 2>/dev/null && return 0
		curl -fsSL --max-time 60 "$URL" -o "$TMP" 2>/dev/null && return 0
	else
		https_proxy="$PROXY" wget -q -T 60 -O "$TMP" "$URL" 2>/dev/null && return 0
		wget -q -T 60 -O "$TMP" "$URL" 2>/dev/null && return 0
	fi
	return 1
}

fetch || { logger -t meow-cnip-bypass "download failed"; echo "download failed" >&2; exit 1; }

# Keep only CIDR-looking lines; refuse a truncated/HTML payload.
grep -E '^[0-9a-fA-F.:]+/[0-9]+$' "$TMP" > "$TMP.clean" || true
count=$(wc -l < "$TMP.clean")
if [ "$count" -lt 1000 ]; then
	logger -t meow-cnip-bypass "payload too small: $count lines, keeping old list"
	echo "payload too small: $count lines, keeping old list" >&2
	exit 1
fi

mkdir -p /etc/meow
if [ -f "$OUT" ] && cmp -s "$TMP.clean" "$OUT"; then
	echo "unchanged ($count prefixes)"
	exit 0
fi

mv "$TMP.clean" "$OUT"
logger -t meow-cnip-bypass "updated bypass list: $count prefixes"
echo "updated: $count prefixes"

if [ "$PARKED" = 0 ] && [ "${1:-}" != "--no-reload" ]; then
	/usr/share/meow/gateway.sh up
fi
