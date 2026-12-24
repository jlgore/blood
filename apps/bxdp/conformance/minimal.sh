#!/bin/sh
# Upstream invokes ./bpftool gen min_core_btf SOURCE OUTPUT PROGRAM.
set -eu
[ "$#" = 5 ] && [ "$1" = gen ] && [ "$2" = min_core_btf ] || exit 2
"${BLOOD_GUEST_BPFTOOL:-./bpftool.real}" "$@"
./bxdp core-operands "$5" "$4" minimal.o >/dev/null
