#!/usr/bin/env bash
# Rung 0/1 LSM harness — host side. Builds the blood-bpf backend tool, the bxdp guest driver,
# and the two rung-1 LSM fixtures (allow-all + deny-all `lsm/file_open`) into an output directory.
# Copy that directory into a disposable BPF-LSM guest and run guest.sh (or use run-local-vm.sh,
# which boots a throwaway qemu guest here). No root or kernel access needed for this step.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
cd "$root"

out=${1:-}
if [[ -z $out ]]; then
    echo "usage: build.sh OUT_DIR [bpfel|bpfeb]" >&2
    exit 2
fi
target=${2:-bpfel}
[[ $target == bpfel || $target == bpfeb ]] || { echo "target must be bpfel or bpfeb" >&2; exit 2; }
mkdir -p "$out"

# The BPF backend tool (blood build has no --bpf-section; blood.drive.main does).
blood build --dev blood.drive.main -o "$out/blood-bpf"
# The guest-side driver (loads/attaches objects through Blood's own loader).
blood build --dev bxdp.main -o "$out/bxdp"

# Rung-1 fixtures (allow-all, deny-all) + rung-2 scoped fixtures (cgroup-exact, cgroup-ancestor/subtree).
# LSM programs must be GPL-licensed.
"$out/blood-bpf" build bxdp.file_open_allow  --target "$target" --bpf-section lsm/file_open --bpf-license GPL -o "$out/allow.o"
"$out/blood-bpf" build bxdp.file_open_deny   --target "$target" --bpf-section lsm/file_open --bpf-license GPL -o "$out/deny.o"
"$out/blood-bpf" build bxdp.file_open_scoped --target "$target" --bpf-section lsm/file_open --bpf-license GPL -o "$out/scoped.o"
"$out/blood-bpf" build bxdp.file_open_scoped_ancestor --target "$target" --bpf-section lsm/file_open --bpf-license GPL -o "$out/ancestor.o"
# Context-arg rung: deny write-opens via ctx_arg0 (the struct file *) + CO-RE read of f_flags.
"$out/blood-bpf" build bxdp.file_open_deny_write --target "$target" --bpf-section lsm/file_open --bpf-license GPL -o "$out/writeflags.o"
# Field-address rung (bpf_d_path prerequisite): same write-deny, but flags read through &file->f_flags
# (CO-RE field address) + probe_read_u32 instead of the fused CoreField load. Must behave identically.
"$out/blood-bpf" build bxdp.file_open_deny_write_via_addr --target "$target" --bpf-section lsm/file_open --bpf-license GPL -o "$out/writeaddr.o"
# bpf_d_path rung: deny opens whose real resolved path (bpf_d_path(&file->f_path)) is >= a patched length.
"$out/blood-bpf" build bxdp.file_open_deny_by_path --target "$target" --bpf-section lsm/file_open --bpf-license GPL -o "$out/bypath.o"
# Rung 3a (PerCpuArray + ByteMap): bpf_d_path into a 4096-byte PerCpuArray PATHBUF + byte-level read/write.
"$out/blood-bpf" build bxdp.file_open_deny_by_path_byte --target "$target" --bpf-section lsm/file_open --bpf-license GPL -o "$out/bypathbyte.o"
# Rung 3b (the crux): full bee-parity bounded path matcher (subtree, postfix, segment, bounded-star + FS_DENY).
"$out/blood-bpf" build bxdp.file_open_match_fs --target "$target" --bpf-section lsm/file_open --bpf-license GPL -o "$out/fsmatch.o"
# Rung 4a (`lsm/socket_connect`): IPv4/IPv6 egress allowlist over 32-byte NetKey + ctx_arg1/ctx_arg2.
"$out/blood-bpf" build bxdp.socket_connect_filter --target "$target" --bpf-section lsm/socket_connect --bpf-license GPL -o "$out/sockconn.o"
# Rung 4b (`lsm/bprm_check_security`): exec allowlist with CO-RE (i_ino, s_dev) pin + bpf_d_path subtree match.
"$out/blood-bpf" build bxdp.bprm_check_security_filter --target "$target" --bpf-section lsm/bprm_check_security --bpf-license GPL -o "$out/bprm.o"
# Rung 4c (`lsm/path_unlink`): dir bpf_d_path + CO-RE dentry->d_name.name + probe_read_kernel_str + bounded matcher.
"$out/blood-bpf" build bxdp.path_unlink_match_fs --target "$target" --bpf-section lsm/path_unlink --bpf-license GPL -o "$out/pathunlink.o"
# Rung 4d (`lsm/path_mkdir`, `lsm/path_chmod`, `lsm/path_rename`): full path_* mutation suite.
"$out/blood-bpf" build bxdp.path_unlink_match_fs --target "$target" --bpf-section lsm/path_mkdir --bpf-license GPL -o "$out/pathmkdir.o"
"$out/blood-bpf" build bxdp.path_only_match_fs --target "$target" --bpf-section lsm/path_chmod --bpf-license GPL -o "$out/pathchmod.o"
"$out/blood-bpf" build bxdp.path_rename_match_fs --target "$target" --bpf-section lsm/path_rename --bpf-license GPL -o "$out/pathrename.o"
# Rung 5a (`ScopeMeta` observe/enforce + 304B `AuditRecord` `RingBuf`): multi-scope audited `lsm/file_open`.
"$out/blood-bpf" build bxdp.file_open_audit --target "$target" --bpf-section lsm/file_open --bpf-license GPL -o "$out/fsaudit.o"
# Rung 5b/6/7 (multi-hook unified ELF): all 17/17 bee LSM hooks with exact bee symbol & uppercase map names in one `.bpf.o`.
"$out/blood-bpf" build bxdp.lsm_bundle_anchor --target "$target" \
  --bpf-section "lsm/socket_create=socket_create,lsm/socket_bind=socket_bind,lsm/socket_connect=socket_connect,lsm/socket_sendmsg=socket_sendmsg,lsm/file_open=file_open,lsm/bprm_check_security=bprm_check_security,lsm/path_unlink=path_unlink,lsm/path_rmdir=path_rmdir,lsm/path_mkdir=path_mkdir,lsm/path_mknod=path_mknod,lsm/path_symlink=path_symlink,lsm/path_truncate=path_truncate,lsm/file_truncate=file_truncate,lsm/path_chmod=path_chmod,lsm/path_chown=path_chown,lsm/path_rename=path_rename,lsm/path_link=path_link" \
  --bpf-license GPL -o "$out/bee_lsm.o"

# Universal eBPF Proof-of-Architecture fixtures (Phases 1–6: zero compiler/loader changes).
"$out/blood-bpf" build bxdp.socket_setsockopt_filter --target "$target" --bpf-section lsm/socket_setsockopt --bpf-license GPL -o "$out/setsockopt.o"
"$out/blood-bpf" build bxdp.cgroup_connect4_filter   --target "$target" --bpf-section cgroup/connect4 --bpf-license GPL -o "$out/cg_connect4.o"
"$out/blood-bpf" build bxdp.sleepable_inode_loop_prog --target "$target" --bpf-section lsm.s/file_open --bpf-license GPL -o "$out/sleepable_loop.o"
"$out/blood-bpf" build bxdp.kfunc_task_from_pid_prog --target "$target" --bpf-section lsm/file_open --bpf-license GPL -o "$out/kfunc_task.o"

cp "$here/guest.sh" "$out/"
echo "built: $out/{blood-bpf,bxdp,allow.o..bee_lsm.o,setsockopt.o,cg_connect4.o,sleepable_loop.o,kfunc_task.o,guest.sh}  (target=$target)"
echo "next: ./run-local-vm.sh $out   (boots a qemu guest), or copy $out into a BPF-LSM guest and run ./guest.sh"
