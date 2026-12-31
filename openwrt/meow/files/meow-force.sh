#!/bin/sh
# Force-capture list: LAN devices (by MAC) whose traffic always enters
# meow, overriding the mainland (cnip) bypass — the router equivalent
# of per-app CNIP exceptions on a phone. Rules then decide (mainland
# DIRECT, app-location groups via SNI sniffing); other devices keep
# the kernel bypass. Private/LAN destinations still stay local.
#
#   meow-force status        print on/off
#   meow-force on            enable force-capture (list kept in place)
#   meow-force off           disable (list retained, not applied)
#   meow-force list          print the MAC list, one per line
#   meow-force set [MAC...]  replace the list (validated, deduped)
#   meow-force apply         reload gateway rules (after manual edits)
#
# List file: /etc/meow/force-macs.txt, one MAC per line, '#' comments.
# Enabled flag: /etc/meow/force-macs.enabled (presence = on). gateway.sh
# reads both on every reload, so meow restarts and meow-cnip-bypass
# refreshes keep the force rules. Independent of meow-bypass: with
# bypass off everything is captured anyway and this is a no-op.
set -u
LIST=/etc/meow/force-macs.txt
FLAG=/etc/meow/force-macs.enabled
GATEWAY=/usr/share/meow/gateway.sh

valid_mac() {
	local h='[0-9a-f][0-9a-f]'
	case "$1" in $h:$h:$h:$h:$h:$h) return 0 ;; *) return 1 ;; esac
}

case "${1:-status}" in
status)
	if [ -f "$FLAG" ]; then echo on; else echo off; fi
	;;
on)
	mkdir -p /etc/meow
	touch "$FLAG"
	"$GATEWAY" up
	echo on
	;;
off)
	rm -f "$FLAG"
	"$GATEWAY" up
	echo off
	;;
list)
	[ -f "$LIST" ] && grep -vE '^[[:space:]]*(#|$)' "$LIST" || true
	;;
set)
	shift
	mkdir -p /etc/meow
	tmp=/tmp/meow-force.$$
	: > "$tmp"
	for mac in "$@"; do
		mac=$(echo "$mac" | tr 'A-F' 'a-f')
		if ! valid_mac "$mac"; then
			echo "invalid MAC: $mac" >&2
			rm -f "$tmp"
			exit 1
		fi
		grep -qx "$mac" "$tmp" || echo "$mac" >> "$tmp"
	done
	mv "$tmp" "$LIST"
	"$GATEWAY" up
	echo ok
	;;
apply)
	"$GATEWAY" up
	echo ok
	;;
*)
	echo "usage: meow-force [status|on|off|list|set MAC...|apply]" >&2
	exit 1
	;;
esac
