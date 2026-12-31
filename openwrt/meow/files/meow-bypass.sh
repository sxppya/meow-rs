#!/bin/sh
# Toggle mainland-IP (cnip) static bypass.
#   meow-bypass status   print on/off
#   meow-bypass off      capture everything (rules decide, Douyin location works)
#   meow-bypass on       restore bypass list (download if missing)
set -u
LIST=/etc/meow/bypass-cidrs.txt
OFF=$LIST.off
GATEWAY=/usr/share/meow/gateway.sh

case "${1:-status}" in
status)
	if [ -s "$LIST" ]; then echo on; else echo off; fi
	;;
off)
	[ -f "$LIST" ] && mv "$LIST" "$OFF"
	"$GATEWAY" up
	echo off
	;;
on)
	if [ -s "$OFF" ]; then
		mv "$OFF" "$LIST"
		"$GATEWAY" up
	else
		/usr/bin/meow-cnip-bypass
	fi
	echo on
	;;
*)
	echo "usage: meow-bypass [status|on|off]" >&2
	exit 1
	;;
esac
