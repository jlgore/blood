#!/usr/bin/env bash
# Compile the pinned upstream inputs in isolation. No root or kernel BPF access.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cross=
runtime=${RUNTIME_DIR:-}
if [[ ${1:-} == --cross ]]; then
    if [[ $# != 4 || ( $2 != bpfeb && $2 != bpfel ) ]]; then
        echo "usage: run.sh --cross bpfel|bpfeb VMLINUX_BTF NEW_DIRECTORY" >&2
        exit 2
    fi
    compiler=${BLOOD:-blood}
    blood build --dev bxdp.main -o "$work/bxdp"
    mkdir "$4"
    cp "$3" "$4/vmlinux.btf"
    for name in guarded unguarded; do
        "$compiler" build "bxdp.core_$name" --target "$2" --bpf-section xdp --bpf-license GPL -o "$4/$name.o"
        "$work/bxdp" core-operands "$4/$name.o" "$4/vmlinux.btf" "$4/$name.patched.o"
    done
    cp "$here/guest.sh" "$4/"
    if [[ -n ${GUEST_BXDP:-} ]]; then
        test -x "$GUEST_BXDP" || { echo "GUEST_BXDP must be executable" >&2; exit 2; }
        cp "$GUEST_BXDP" "$4/bxdp"
    fi
    if [[ -z ${GUEST_CC:-} ]]; then exit 0; fi
    cross=$2
    runtime=$4/upstream
fi
clang=${CLANG:-$(command -v clang-21 || command -v clang)}
cc_bin=$(command -v cc || echo "$clang")
includes=(-I/usr/include/$("$cc_bin" -dumpmachine))
if [[ -n ${LIBBPF_INCLUDE:-} ]]; then includes+=("-I$LIBBPF_INCLUDE"); fi
"$clang" --version | head -1
while read -r hash source; do
    if [[ -n ${LINUX_PROGS:-} ]]; then
        cp "$LINUX_PROGS/$source" "$work/$source"
    else
        curl -fsSL --retry 3 "https://raw.githubusercontent.com/torvalds/linux/v6.12/tools/testing/selftests/bpf/progs/$source" -o "$work/$source"
    fi
done < "$here/linux-v6.12.sha256"
(
    cd "$work"
    sha256sum --quiet -c "$here/linux-v6.12.sha256"
    if [[ ${BE_OPERANDS:-0} == 1 || ${CROSS_ABI:-0} == 1 || $cross == bpfeb ]]; then mkdir be; fi
    for source in *.c; do
        if [[ -d be ]]; then
            "$clang" -target bpfeb -O2 -g -ffreestanding "${includes[@]}" -c "$source" -o "be/${source%.c}.o"
        fi
        "$clang" -target bpfel -O2 -g -ffreestanding "${includes[@]}" -c "$source" -o "${source%.c}.o"
    done
)
if [[ -z $cross ]]; then
    if [[ -n ${BXDP:-} ]]; then
        cp "$BXDP" "$work/bxdp"
    else
        "${BLOOD:-blood}" build --dev bxdp.main -o "$work/bxdp"
    fi
fi
if [[ ${CROSS_ABI:-0} == 1 ]]; then
    # Derive target BTF from native ABI DWARF, independent of the BPF frontend.
    for arch in armv7-linux-gnueabihf i386-linux-gnu aarch64-linux-gnu riscv64-linux-gnu; do
        while read -r name expected; do
            case $name in
                size|size___diff_sz|size___diff_offs|ptr_as_arr|ptr_as_arr___diff_sz) ;;
                *) continue ;;
            esac
            case "$arch/$name" in
                armv7*/size|i386*/size) expected=4,0,4,4,4,8,16,12,4,16,4,28,4,32,4,36 ;;
                armv7*/size___diff_sz|i386*/size___diff_sz) expected=8,0,12,8,124,20,10,144,1,145,4,156,8,160,8,168 ;;
                armv7*/size___diff_offs|i386*/size___diff_offs) expected=4,36,4,32,4,28,16,12,4,16,4,8,4,4,4,0 ;;
            esac
            "$clang" -target "$arch" -ffreestanding -O2 -g -c "$work/btf__core_reloc_$name.c" -o "$work/$arch.o"
            "${PAHOLE:-pahole}" --btf_gen_floats --btf_encode_detached="$work/$arch.btf" "$work/$arch.o"
            actual=$("$work/bxdp" core-operands "$work/test_core_reloc_${name%%__*}.o" "$work/$arch.btf")
            if [[ $actual != "$expected" ]]; then
                echo "$arch $name expected $expected received $actual" >&2
                exit 1
            fi
        done < "$here/expected.txt"
        echo "$arch CO-RE size and pointer layouts passed"
    done
fi
if [[ -n $runtime ]]; then
    mkdir "$runtime"
    mkdir -p "$work"/{prog_tests,progs,bpf_testmod}
    cp "$work/core_reloc_types.h" "$work/progs/"
    while read -r hash source; do
        if [[ -n ${LINUX_PROGS:-} ]]; then
            src="$LINUX_PROGS/../$source"
            if [[ ! -f $src ]]; then src="$LINUX_PROGS/${source##*/}"; fi
            cp "$src" "$work/$source"
        else
            curl -fsSL --retry 3 "https://raw.githubusercontent.com/torvalds/linux/v6.12/tools/testing/selftests/bpf/$source" -o "$work/$source"
        fi
    done < "$here/runtime.sha256"
    (cd "$work" && sha256sum --quiet -c "$here/runtime.sha256")
    if [[ -n $cross ]]; then
        "$GUEST_CC" -O2 -I"$work" -I"$here" "$work/prog_tests/core_reloc.c" -lbpf -o "$runtime/test_progs"
        if [[ -z ${GUEST_BXDP:-} ]]; then
            "$clang" -target "$cross" -O2 -g -ffreestanding "${includes[@]}" -c "$work/progs/test_core_reloc_kernel.c" -o "$work/kernel.local.o"
            "$work/bxdp" core-operands "$work/kernel.local.o" "$4/vmlinux.btf" "$runtime/kernel.o"
        fi
    else
        cc -O2 -I"$work" -I"$here" "${includes[@]}" "$work/prog_tests/core_reloc.c" \
            "${LIBBPF_LIB:--lbpf}" -l:libelf.so.1 -l:libz.so.1 -o "$runtime/test_progs"
        cp "$work/bxdp" "$runtime/"
        cp "$here/guest.sh" "$runtime/"
    fi
    if [[ -z $cross || -n ${GUEST_BXDP:-} ]]; then
        "$clang" -target "${cross:-bpfel}" -O2 -g -ffreestanding "${includes[@]}" -c "$work/progs/test_core_reloc_kernel.c" -o "$runtime/kernel.local.o"
        "$clang" -target "${cross:-bpfel}" -O2 -g -ffreestanding "${includes[@]}" -I"$here" -c "$work/progs/test_core_reloc_module.c" -o "$runtime/module.local.o"
        if [[ -n $cross || -n ${BPFTOOL:-} ]]; then
            if [[ -n $cross ]]; then
                ln -s ../bxdp "$runtime/bxdp"
            else
                cp "$BPFTOOL" "$runtime/bpftool.real"
            fi
            cp "$here/minimal.sh" "$runtime/bpftool"
            src=$work
            if [[ $cross == bpfeb ]]; then src=$work/be; fi
            for obj in "$src"/test_core_reloc_*.o; do
                name=$(basename "$obj" .o)
                cp "$obj" "$runtime/$name.bpf.o"
            done
        fi
    fi
fi
passed=0
failed=0
while read -r name expected; do
    target=${name#direct_}
    family=${target%%__*}
    if [[ $family == bitfields ]]; then
        if [[ $name == direct_* ]]; then family=bitfields_direct; else family=bitfields_probed; fi
    fi
    if [[ -d $work/be ]]; then
        be_expected=$expected
        if [[ $family == bitfields_* && $expected != error ]]; then
            # The reference tuples are offset,size,left,signed,right,right.
            # For MSB-first allocation the bit offset is right minus left.
            IFS=, read -ra fields <<< "$expected"
            be_expected=
            for ((i=0; i<${#fields[@]}; i+=6)); do
                width=${fields[i+1]}
                shift=$((64 - width * 8 + fields[i+4] - fields[i+2]))
                be_expected+="${be_expected:+,}${fields[i]},$width"
                # The BE probe also relocates its destination alignment.
                if [[ $family == bitfields_probed ]]; then be_expected+=",$width"; fi
                be_expected+=",$shift,${fields[i+3]},${fields[i+4]},${fields[i+5]}"
            done
        fi
        status=0
        got=$("$work/bxdp" core-operands "$work/be/test_core_reloc_$family.o" "$work/be/btf__core_reloc_$target.o" "$work/be/out.o") || status=$?
        if [[ $be_expected == error && $status == 1 && $got == "error "* ]]; then
            got=error
        elif [[ $status != 0 || $be_expected == error ]]; then
            echo "bpfeb $name unexpected status $status ($got)" >&2
            exit 1
        fi
        if [[ $got != "$be_expected" ]]; then
            echo "bpfeb $name expected $be_expected received $got" >&2
            exit 1
        fi
    fi
    output=()
    if [[ -n $runtime ]]; then
        case_name=$name
        if [[ $family == bitfields_direct ]]; then case_name=direct:$target; fi
        if [[ $family == bitfields_probed ]]; then case_name=probed:$target; fi
        if [[ $cross == bpfeb ]]; then
            cp "$work/be/btf__core_reloc_$target.o" "$runtime/btf__core_reloc_$target.bpf.o"
            if [[ $expected != error ]]; then cp "$work/be/out.o" "$runtime/$case_name.o"; fi
        else
            cp "$work/btf__core_reloc_$target.o" "$runtime/btf__core_reloc_$target.bpf.o"
            output=("$runtime/$case_name.o")
        fi
    fi
    status=0
    actual=$("$work/bxdp" core-operands "$work/test_core_reloc_$family.o" "$work/btf__core_reloc_$target.o" "${output[@]}") || status=$?
    want=0
    if [[ $expected == error ]]; then
        want=1
        if [[ $actual == "error "* ]]; then actual=error; fi
    fi
    if [[ $status == "$want" && $actual == "$expected" ]]; then
        if [[ -n $runtime && $expected == error ]]; then touch "$runtime/$case_name.reject"; fi
        passed=$((passed+1))
    else
        printf '%s failed (exit %s)\n  expected %s\n  received %s\n' "$name" "$status" "$expected" "$actual" >&2
        failed=$((failed+1))
    fi
done < "$here/expected.txt"
printf 'Linux v6.12 CO-RE operands   %d passed   %d failed\n' "$passed" "$failed"
[[ $failed == 0 && $passed == 74 ]]
if [[ -d $work/be ]]; then echo "Linux v6.12 bpfeb operands   $passed passed"; fi
