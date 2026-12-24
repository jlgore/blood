#!/bin/sh
# Run only inside a disposable Linux test VM with sysfs mounted.
set -eu
cd "$(dirname "$0")"
if [ "${1:-}" = --cross ]; then
    # Each guest directory is tied to one kernel and byte order.
    cmp vmlinux.btf /sys/kernel/btf/vmlinux
    pin=$(mktemp -d /sys/fs/bpf/blood-cross-XXXXXX)/prog
    work=$(mktemp -d)
    trap 'rm -f "$pin"; rmdir "${pin%/*}"; rm -rf "$work"' EXIT
    if [ -x ./bxdp ]; then
        ./bxdp core-demo guarded.o unguarded.o
        ./bxdp demo
        ./bxdp core-operands guarded.o vmlinux.btf "$work/guarded.o"
        cmp guarded.patched.o "$work/guarded.o"
    fi
    dd if=/dev/zero of="$work/packet" bs=64 count=1
    for obj in guarded.o guarded.patched.o; do
        bpftool prog load "$obj" "$pin"
        bpftool prog run pinned "$pin" data_in "$work/packet" >"$work/result"
        cat "$work/result"
        grep -q '^Return value: 2,' "$work/result"
        rm "$pin"
    done
    if bpftool -d prog load unguarded.patched.o "$pin" >"$work/log" 2>&1; then
        echo "Unexpected verifier acceptance" >&2
        exit 1
    fi
    grep 'invalid func unknown#195896080' "$work/log" || { cat "$work/log" >&2; exit 1; }
    echo "CO-RE controls passed on $(uname -m) $(uname -r)"
    if [ ! -d upstream ]; then
        [ "${2:-}" != --require-module ] || { echo "Module tests require GUEST_CC and GUEST_BXDP" >&2; exit 1; }
        exit 0
    fi
    if [ ! -x ./bxdp ]; then
        if [ -r /sys/kernel/btf/bpf_testmod ] || [ "${2:-}" = --require-module ]; then
            echo "Cross module tests require GUEST_BXDP" >&2
            exit 1
        fi
        (cd upstream && ./test_progs)
        exit 0
    fi
    shift
    cd upstream
    BLOOD_GUEST_BPFTOOL=$(command -v bpftool)
    export BLOOD_GUEST_BPFTOOL
fi
./bxdp core-operands kernel.local.o /sys/kernel/btf/vmlinux kernel.o
if [ -r /sys/kernel/btf/bpf_testmod ]; then
    ./bxdp core-module module.local.o --auto module_probed.o
    cp module_probed.o module_direct.o
elif [ "${1:-}" = --require-module ]; then
    echo "Missing bpf_testmod split BTF" >&2
    exit 1
fi
./test_progs
if [ -x ./bpftool ]; then ./test_progs --minimal; fi
