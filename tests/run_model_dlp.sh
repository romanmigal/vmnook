#!/bin/sh
# Run only in a fresh, empty network namespace with no external interfaces.
set -eu
[ "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)" ]
[ -z "$(ip -o addr show scope global)" ]
[ -z "$(ip route show default)" ]
ip link set lo up
ip address add 172.16.0.2/32 dev lo
exec python3 -B tests/model_dlp.py "$1"
