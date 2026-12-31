#!/usr/bin/env bash
# Rung-1/2 LSM kernel gate, self-contained: assemble a minimal initramfs around the bxdp driver and
# the allow.o/deny.o/scoped.o/ancestor.o/writeflags.o/writeaddr.o/bypath.o fixtures, then boot a throwaway
# qemu guest with BPF-LSM on and run the gate.
#
# Needs: the output dir from build.sh (bxdp, allow.o, deny.o, scoped.o, ancestor.o, writeflags.o, writeaddr.o, bypath.o, bypathbyte.o, fsmatch.o), qemu-system-x86_64, a BPF-LSM kernel
# bzImage, a static busybox, and bxdp's dynamic loader + libc. The kernel/busybox are fetched via
# nix by default; override with env KERNEL_BZIMAGE / BUSYBOX_STATIC_BIN if you have your own.
# KVM (/dev/kvm) is strongly recommended; -cpu host passes the native ISA the Blood binary targets.
set -euo pipefail
out=${1:-}
[[ -n $out && -x "$out/bxdp" && -f "$out/allow.o" && -f "$out/deny.o" && -f "$out/scoped.o" && -f "$out/ancestor.o" && -f "$out/writeflags.o" && -f "$out/writeaddr.o" && -f "$out/bypath.o" && -f "$out/bypathbyte.o" && -f "$out/fsmatch.o" && -f "$out/sockconn.o" && -f "$out/bprm.o" && -f "$out/pathunlink.o" && -f "$out/pathmkdir.o" && -f "$out/pathchmod.o" && -f "$out/pathrename.o" && -f "$out/fsaudit.o" && -f "$out/bee_lsm.o" ]] || {
    echo "usage: run-local-vm.sh OUT_DIR   (OUT_DIR from build.sh; needs bxdp, allow.o..bee_lsm.o)" >&2; exit 2; }

bzImage=${KERNEL_BZIMAGE:-}
busybox=${BUSYBOX_STATIC_BIN:-}
if [[ -z $bzImage ]]; then bzImage="$(nix build nixpkgs#linux --no-link --print-out-paths)/bzImage"; fi
if [[ -z $busybox ]]; then busybox="$(nix build nixpkgs#pkgsStatic.busybox --no-link --print-out-paths)/bin/busybox"; fi
[[ -f $bzImage ]] || { echo "no kernel bzImage at $bzImage" >&2; exit 2; }
[[ -x $busybox ]] || { echo "no static busybox at $busybox" >&2; exit 2; }

# bxdp's ELF interpreter (dynamic loader) and the libc beside it.
interp=$(readelf -l "$out/bxdp" | sed -n 's/.*program interpreter: \(.*\)\]/\1/p' | tr -d ' ')
[[ -n $interp && -f $interp ]] || { echo "could not resolve bxdp interpreter ($interp)" >&2; exit 2; }
libdir=$(dirname "$interp")

# Host-side ELF ABI check: verify bee_lsm.o exports all 17 exact `bee-lsm` hook symbols + uppercase maps.
_syms=$(readelf -sW "$out/bee_lsm.o" 2>/dev/null)
for _h in socket_create socket_bind socket_connect socket_sendmsg file_open bprm_check_security \
          path_unlink path_rmdir path_mkdir path_mknod path_symlink path_truncate file_truncate \
          path_chmod path_chown path_rename path_link; do
    echo "$_syms" | grep -Eq "[[:space:]]${_h}$" || { echo "run-local-vm.sh: bee_lsm.o missing bee hook symbol '$_h'" >&2; exit 1; }
done
for _m in SCOPES FS_DENY NET_ALLOW WIRE_IFACE EXEC_ALLOW EXFIL_SENSITIVE EXFIL_TAINT AUDIT_RB; do
    echo "$_syms" | grep -Eq "[[:space:]]${_m}$" || { echo "run-local-vm.sh: bee_lsm.o missing bee map symbol '$_m'" >&2; exit 1; }
done
echo "host ABI check: bee_lsm.o exports all 17/17 bee hook symbols + 8/8 uppercase bee maps"

R="$out/root"; rm -rf "$R"; mkdir -p "$R"/{bin,proc,sys,dev} "$R$libdir"
cp "$busybox" "$R/bin/busybox"
for a in sh mount umount mkdir cat echo sleep kill ls uname poweroff dmesg head grep mkfifo stat ip cp ln mv rm chmod chown mknod truncate rmdir true diff sed sort wc ping arping; do ln -sf busybox "$R/bin/$a"; done
cp "$out/bxdp" "$R/bin/bxdp"
cp -L "$interp" "$R$interp"
cp -L "$libdir/libc.so.6" "$R$libdir/libc.so.6"
cp "$out/allow.o" "$out/deny.o" "$out/scoped.o" "$out/ancestor.o" "$out/writeflags.o" "$out/writeaddr.o" "$out/bypath.o" "$out/bypathbyte.o" "$out/fsmatch.o" "$out/sockconn.o" "$out/bprm.o" "$out/pathunlink.o" "$out/pathmkdir.o" "$out/pathchmod.o" "$out/pathrename.o" "$out/fsaudit.o" "$out/bee_lsm.o" "$out/setsockopt.o" "$out/cg_connect4.o" "$out/sleepable_loop.o" "$out/kfunc_task.o" "$R/"
if [[ -f "$out/clang_interop.o" ]]; then cp "$out/clang_interop.o" "$R/"; fi
# Optional Rust bee oracle (unmodified bee-lsm + bee-shadow-oracle) for live shadow-mode differential (Gate 18).
if [[ -n ${BEE_RUST_LSM:-} && -f ${BEE_RUST_LSM:-} && -n ${BEE_SHADOW_ORACLE:-} && -x ${BEE_SHADOW_ORACLE:-} ]]; then
    cp "$BEE_RUST_LSM" "$R/bee-rust-lsm"
    cp "$BEE_SHADOW_ORACLE" "$R/bin/bee-shadow-oracle"
    if [[ -f /usr/lib/x86_64-linux-gnu/libgcc_s.so.1 ]]; then
        cp -L /usr/lib/x86_64-linux-gnu/libgcc_s.so.1 "$R$libdir/libgcc_s.so.1"
    fi
fi

cat > "$R/init" <<'INIT'
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sys /sys 2>/dev/null
mount -t devtmpfs dev /dev 2>/dev/null
mount -t bpf bpf /sys/fs/bpf 2>/dev/null
mount -t securityfs sec /sys/kernel/security 2>/dev/null
echo "=== rung1+2 LSM kernel gate: $(uname -r) ==="
echo -n "active LSMs: "; cat /sys/kernel/security/lsm 2>/dev/null; echo
fail() { echo "RESULT: FAIL - $1"; poweroff -f; }
[ -r /sys/kernel/btf/vmlinux ] || fail "no /sys/kernel/btf/vmlinux (CONFIG_DEBUG_INFO_BTF)"
case ",$(cat /sys/kernel/security/lsm 2>/dev/null)," in
  *,bpf,*|*bpf*) echo "bpf-lsm: active" ;;
  *) fail "bpf not in active LSM list (need CONFIG_BPF_LSM + lsm=...,bpf)" ;;
esac
echo "# gate 1 - verifier accepts deny-all LSM program (load only, never attached)"
bxdp lsm-load /deny.o || fail "deny-all did not load"
echo "# gate 2 - allow-all loads, attaches, holds, detaches"
# Hold bxdp's stdin open via a fifo so it keeps the link attached (a byte on the fifo detaches it).
mkfifo /hold
bxdp lsm-attach /allow.o </hold >/attach.out 2>&1 & pid=$!
exec 7>/hold   # keep the write end open so bxdp's stdin read blocks
sleep 1
kill -0 "$pid" 2>/dev/null || { cat /attach.out; fail "allow-all load/attach failed"; }
grep -q "^attached " /attach.out || { cat /attach.out; fail "allow-all did not report attach"; }
echo "attach: holding link ($(cat /attach.out))"
echo "# gate 3 - host stays live while allow-all is attached"
cat /proc/self/status >/dev/null 2>&1 || fail "file open blocked under allow-all"
echo "liveness: ok"
echo x >&7; exec 7>&-   # deliver a byte -> bxdp read returns -> clean detach
sleep 1
kill -0 "$pid" 2>/dev/null && kill "$pid" 2>/dev/null

echo "# gate 4 (rung 2) - scoped deny: deny inside the target cgroup, allow outside"
mount -t cgroup2 cgroup2 /sys/fs/cgroup 2>/dev/null
mkdir -p /sys/fs/cgroup/rung2 || fail "cannot create cgroup (need cgroup2)"
cgid=$(stat -c %i /sys/fs/cgroup/rung2)
echo "target cgroup id (get_current_cgroup_id): $cgid"
mkfifo /hold2
bxdp lsm-attach /scoped.o --global cgid="$cgid" </hold2 >/scoped.out 2>&1 & pid2=$!
exec 8>/hold2
sleep 1
kill -0 "$pid2" 2>/dev/null || { cat /scoped.out; fail "scoped program load/attach failed"; }
grep -q "^attached " /scoped.out || { cat /scoped.out; fail "scoped program did not report attach"; }
# OUTSIDE the target cgroup (init stays in the root cgroup): a file open must succeed.
if read _x < /proc/sys/kernel/ostype 2>/dev/null; then echo "outside cgroup: open ALLOWED (ok)"; else fail "open denied outside target cgroup"; fi
# INSIDE the target cgroup: a child moves itself in, then a file open must be denied (-EPERM).
inside=$(sh -c 'echo $$ > /sys/fs/cgroup/rung2/cgroup.procs; if read _x < /proc/sys/kernel/ostype 2>/dev/null; then echo ALLOWED; else echo DENIED; fi')
echo "inside cgroup: open $inside"
[ "$inside" = DENIED ] || fail "scoped deny did not apply inside target cgroup (got $inside)"
echo x >&8; exec 8>&-
sleep 1
kill -0 "$pid2" 2>/dev/null && kill "$pid2" 2>/dev/null

echo "# gate 5 (rung 2, helper 2) - subtree deny: deny a target cgroup AND its descendants via ancestor id"
# Build a two-level subtree: rung2b (level 1, the ancestor we key on) and rung2b/child (level 2).
mkdir -p /sys/fs/cgroup/rung2b/child || fail "cannot create nested cgroup"
anc=$(stat -c %i /sys/fs/cgroup/rung2b)
echo "target ancestor cgroup id (level 1): $anc"
mkfifo /hold3
bxdp lsm-attach /ancestor.o --global anc_level=1 --global anc_cgid="$anc" </hold3 >/ancestor.out 2>&1 & pid3=$!
exec 9>/hold3
sleep 1
kill -0 "$pid3" 2>/dev/null || { cat /ancestor.out; fail "ancestor program load/attach failed"; }
grep -q "^attached " /ancestor.out || { cat /ancestor.out; fail "ancestor program did not report attach"; }
# OUTSIDE the subtree (init in the root cgroup): ancestor-at-level-1 does not exist -> allowed.
if read _x < /proc/sys/kernel/ostype 2>/dev/null; then echo "outside subtree: open ALLOWED (ok)"; else fail "open denied outside target subtree"; fi
# INSIDE a DESCENDANT (child of the target): the task's OWN cgroup id != target, but its ancestor at
# level 1 IS the target -> denied. This is the subtree match that exact-match (gate 4) cannot express.
inside=$(sh -c 'echo $$ > /sys/fs/cgroup/rung2b/child/cgroup.procs; if read _x < /proc/sys/kernel/ostype 2>/dev/null; then echo ALLOWED; else echo DENIED; fi')
echo "inside descendant cgroup: open $inside"
[ "$inside" = DENIED ] || fail "subtree deny did not apply to a descendant (got $inside)"
echo x >&9; exec 9>&-
sleep 1
kill -0 "$pid3" 2>/dev/null && kill "$pid3" 2>/dev/null

echo "# gate 6 (ctx-arg rung) - in the target cgroup, deny WRITE-opens via ctx_arg0 + CO-RE f_flags read"
# Scoped to a cgroup so the host stays writable (a global write-deny would brick the gate itself).
# Inside the target cgroup, read-opens are allowed but write-opens are denied; the read/write split
# is keyed entirely on f_flags read THROUGH the context argument (ctx_arg0 -> struct file *).
mkdir -p /sys/fs/cgroup/rung2w || fail "cannot create write-deny test cgroup"
wcgid=$(stat -c %i /sys/fs/cgroup/rung2w)
echo "write-deny target cgroup id: $wcgid"
echo hello > /ctxprobe || fail "could not pre-create /ctxprobe"
mkfifo /hold4
bxdp lsm-attach /writeflags.o --global cgid="$wcgid" </hold4 >/writeflags.out 2>&1 & pid4=$!
exec 6>/hold4
sleep 1
kill -0 "$pid4" 2>/dev/null || { cat /writeflags.out; fail "write-deny program load/attach failed"; }
grep -q "^attached " /writeflags.out || { cat /writeflags.out; fail "write-deny program did not report attach"; }
# Host (root cgroup) write still works -> proves the policy is correctly scoped, not global.
echo scoped-ok > /ctxprobe2 || fail "host write denied (write-deny leaked outside target cgroup)"
# A child joins the target cgroup, then tries a read-open (must ALLOW) and a write-open (must DENY).
# NOTE: no `2>/dev/null` here — opening /dev/null for write is itself a write-open that this policy
# denies inside the cgroup, which would corrupt the read probe. Stray deny messages on stderr are ok.
res=$(sh -c 'echo $$ > /sys/fs/cgroup/rung2w/cgroup.procs
  if read _x < /ctxprobe; then r=RALLOW; else r=RDENY; fi
  if echo x > /ctxprobe; then w=WALLOW; else w=WDENY; fi
  echo "$r $w"')
echo "inside cgroup: $res"
echo x >&6; exec 6>&-
sleep 1
kill -0 "$pid4" 2>/dev/null && kill "$pid4" 2>/dev/null
[ "$res" = "RALLOW WDENY" ] || fail "ctx-arg write-deny wrong (got '$res', want 'RALLOW WDENY') — ctx_arg0/CO-RE f_flags read failed"

echo "# gate 7 (field-address rung) - same write-deny, but flags read via &file->f_flags + probe_read"
# The ONLY difference from gate 6 is where the mode bits come from: FileFlags.addr(file) (a CO-RE
# field-address relocation) + probe_read_u32, instead of the fused FileFlags.read(file). A correct
# field-address relocation makes this behave byte-for-byte like gate 6 (RALLOW WDENY); a wrong offset
# reads the wrong bytes and the verdict diverges. This is the prerequisite primitive for bpf_d_path
# (which needs &file->f_path). Same cgroup-scoped safety harness so the host stays writable.
mkdir -p /sys/fs/cgroup/rung2a || fail "cannot create field-address test cgroup"
acgid=$(stat -c %i /sys/fs/cgroup/rung2a)
echo "field-address target cgroup id: $acgid"
echo hello > /addrprobe || fail "could not pre-create /addrprobe"
mkfifo /hold5
bxdp lsm-attach /writeaddr.o --global cgid="$acgid" </hold5 >/writeaddr.out 2>&1 & pid5=$!
exec 5>/hold5
sleep 1
kill -0 "$pid5" 2>/dev/null || { cat /writeaddr.out; fail "field-address program load/attach failed"; }
grep -q "^attached " /writeaddr.out || { cat /writeaddr.out; fail "field-address program did not report attach"; }
# Host (root cgroup) write still works -> policy is cgroup-scoped, not global.
echo scoped-ok > /addrprobe2 || fail "host write denied (field-address write-deny leaked outside cgroup)"
ares=$(sh -c 'echo $$ > /sys/fs/cgroup/rung2a/cgroup.procs
  if read _x < /addrprobe; then r=RALLOW; else r=RDENY; fi
  if echo x > /addrprobe; then w=WALLOW; else w=WDENY; fi
  echo "$r $w"')
echo "inside cgroup: $ares"
echo x >&5; exec 5>&-
sleep 1
kill -0 "$pid5" 2>/dev/null && kill "$pid5" 2>/dev/null
[ "$ares" = "RALLOW WDENY" ] || fail "field-address write-deny wrong (got '$ares', want 'RALLOW WDENY') — &file->f_flags CO-RE relocation failed"
[ "$ares" = "$res" ] || fail "field-address verdict ($ares) differs from ctx-arg read verdict ($res) — addr != read"

echo "# gate 8 (bpf_d_path rung) - deny opens whose REAL resolved path is >= a length threshold"
# The new variable vs gate 7 is the bpf_d_path helper call: &file->f_path (a CO-RE field address, as in
# gate 7) feeds bpf_d_path, which walks the dentry/mount to the mount-root-relative pathname. The deny is
# keyed on the resolved path LENGTH (incl. NUL) — the minimal property that still requires the helper to
# run and resolve a real path. Cgroup-scoped so the host stays usable. Two probe files bracket the
# threshold: a short path (allowed) and a long path (denied).
mkdir -p /sys/fs/cgroup/rung2p || fail "cannot create d_path test cgroup"
pcgid=$(stat -c %i /sys/fs/cgroup/rung2p)
echo "d_path target cgroup id: $pcgid"
echo short > /dp_s                                                   # resolved path "/dp_s" (6 bytes incl NUL)
echo long  > /dp_long_pathname_that_exceeds_the_dpath_threshold      # ~55-byte resolved path
mkfifo /hold6
# threshold 16: "/dp_s" (6) < 16 -> allowed; the long path (>16) -> denied. /dev/null (10) stays allowed,
# so `2>/dev/null` in the probe is safe here (unlike the write-deny gates).
bxdp lsm-attach /bypath.o --global cgid="$pcgid" --global pathlen=16 </hold6 >/bypath.out 2>&1 & pid6=$!
exec 4>/hold6
sleep 1
kill -0 "$pid6" 2>/dev/null || { cat /bypath.out; fail "d_path program load/attach failed (verifier may reject bpf_d_path on lsm/file_open)"; }
grep -q "^attached " /bypath.out || { cat /bypath.out; fail "d_path program did not report attach"; }
# Host (root cgroup) can still open the long path -> policy is cgroup-scoped, not global.
read _x < /dp_long_pathname_that_exceeds_the_dpath_threshold 2>/dev/null || fail "host open of long path denied (d_path deny leaked outside cgroup)"
pres=$(sh -c 'echo $$ > /sys/fs/cgroup/rung2p/cgroup.procs
  if read _x < /dp_s 2>/dev/null; then s=SALLOW; else s=SDENY; fi
  if read _x < /dp_long_pathname_that_exceeds_the_dpath_threshold 2>/dev/null; then l=LALLOW; else l=LDENY; fi
  echo "$s $l"')
echo "inside cgroup: $pres"
echo x >&4; exec 4>&-
sleep 1
kill -0 "$pid6" 2>/dev/null && kill "$pid6" 2>/dev/null
[ "$pres" = "SALLOW LDENY" ] || fail "d_path path-length deny wrong (got '$pres', want 'SALLOW LDENY') — bpf_d_path(&file->f_path) failed"

echo "# gate 9 (rung 3a: PerCpuArray + ByteMap) - bpf_d_path into 4096B PATHBUF + byte-level deny"
# Two files of the EXACT SAME LENGTH (/a_bmap_probe vs /z_bmap_probe, both 13 bytes): length cannot
# distinguish them. The deny keys on buf[0]=='/' and buf[1]=='z' (122) after roundtripping buf[1]
# through offset 4094 of the 4096-byte PerCpuArray map value (well past the 512-byte stack limit).
mkdir -p /sys/fs/cgroup/rung3a || fail "cannot create rung3a test cgroup"
bcgid=$(stat -c %i /sys/fs/cgroup/rung3a)
echo "rung3a target cgroup id: $bcgid"
echo ok > /a_bmap_probe
echo secret > /z_bmap_probe
mkfifo /hold7
bxdp lsm-attach /bypathbyte.o --global cgid="$bcgid" --global deny_ch=122 </hold7 >/bypathbyte.out 2>&1 & pid7=$!
exec 3>/hold7
sleep 1
kill -0 "$pid7" 2>/dev/null || { cat /bypathbyte.out; fail "rung3a ByteMap/PerCpuArray program load/attach failed"; }
grep -q "^attached " /bypathbyte.out || { cat /bypathbyte.out; fail "rung3a program did not report attach"; }
# Host (root cgroup) can still open /z_bmap_probe -> policy is cgroup-scoped.
read _x < /z_bmap_probe 2>/dev/null || fail "host open of /z_bmap_probe denied (rung3a deny leaked outside cgroup)"
bres=$(sh -c 'echo $$ > /sys/fs/cgroup/rung3a/cgroup.procs
  if read _x < /a_bmap_probe 2>/dev/null; then a=AALLOW; else a=ADENY; fi
  if read _x < /z_bmap_probe 2>/dev/null; then z=ZALLOW; else z=ZDENY; fi
  echo "$a $z"')
echo "inside cgroup: $bres"
echo x >&3; exec 3>&-
sleep 1
kill -0 "$pid7" 2>/dev/null && kill "$pid7" 2>/dev/null
[ "$bres" = "AALLOW ZDENY" ] || fail "rung3a path-byte deny wrong (got '$bres', want 'AALLOW ZDENY') — PerCpuArray ByteMap d_path/load/store failed"

echo "# gate 10 (rung 3b: full bee-parity bounded path matcher) - all 4 rule kinds + specificity + write-default-deny"
mkdir -p /sys/fs/cgroup/rung3b /m_work/ro /m_work/secret /m_work/vault /m_work/vaults || fail "cannot create rung3b dirs"
mcgid=$(stat -c %i /sys/fs/cgroup/rung3b)
echo "rung3b target cgroup id: $mcgid"
echo ok > /m_work/ok.txt
echo ro > /m_work/ro/file.txt
echo sec > /m_work/secret/id
echo key > /m_work/app.key
echo v1 > /m_work/vault/data
echo v2 > /m_work/vaults/ok
echo tok > /m_work/tok_prod.txt
echo ul > /m_unlisted
mkfifo /hold8
bxdp lsm-attach /fsmatch.o --global cgid="$mcgid" --global write_default_deny=1 \
  --fs-rule subtree:write:/m_work \
  --fs-rule subtree:read:/m_work/ro \
  --fs-rule subtree:deny:/m_work/secret \
  --fs-rule postfix:deny:.key \
  --fs-rule segment:deny:vault \
  --fs-rule star:deny:tok*.txt \
  </hold8 >/fsmatch.out 2>&1 & pid8=$!
exec 3>/hold8
# Wait up to 20s for the kernel verifier to finish loading & attaching the 1.9k-insn matcher.
_w=0
while [ $_w -lt 20 ]; do
  grep -q "^attached " /fsmatch.out 2>/dev/null && break
  kill -0 "$pid8" 2>/dev/null || { cat /fsmatch.out; fail "rung3b bounded path matcher failed to load/attach (verifier log above)"; }
  sleep 1
  _w=$((_w + 1))
done
grep -q "^attached " /fsmatch.out || { cat /fsmatch.out; fail "rung3b program did not report attach within 20s"; }
# Host (root cgroup) unaffected on denied paths.
read _x < /m_work/secret/id || fail "host read of /m_work/secret/id denied (rung3b leaked outside cgroup)"
mres=$(sh -c 'echo $$ > /sys/fs/cgroup/rung3b/cgroup.procs
  if echo w > /m_work/ok.txt; then p1=WOK; else p1=WFAIL; fi
  if read _x < /m_work/ro/file.txt; then p2=RRO; else p2=RROFAIL; fi
  if echo w > /m_work/ro/file.txt; then p3=WROFAIL; else p3=WRODENY; fi
  if read _x < /m_work/secret/id; then p4=SECFAIL; else p4=SECDENY; fi
  if read _x < /m_work/app.key; then p5=KEYFAIL; else p5=KEYDENY; fi
  if read _x < /m_work/vault/data; then p6=VLTFAIL; else p6=VLTDENY; fi
  if read _x < /m_work/vaults/ok; then p7=VLTSOK; else p7=VLTSFAIL; fi
  if read _x < /m_work/tok_prod.txt; then p8=TOKFAIL; else p8=TOKDENY; fi
  if read _x < /m_unlisted; then p9=ULR; else p9=ULRFAIL; fi
  if echo w > /m_unlisted; then p10=ULWFAIL; else p10=ULWDENY; fi
  echo "$p1 $p2 $p3 $p4 $p5 $p6 $p7 $p8 $p9 $p10"')
echo "inside cgroup: $mres"
echo x >&3; exec 3>&-
sleep 1
kill -0 "$pid8" 2>/dev/null && kill "$pid8" 2>/dev/null
want="WOK RRO WRODENY SECDENY KEYDENY VLTDENY VLTSOK TOKDENY ULR ULWDENY"
[ "$mres" = "$want" ] || fail "rung3b path matcher wrong (got '$mres', want '$want')"

echo "# gate 11 (rung 4a: lsm/socket_connect) - IPv4/IPv6 NetAllow egress filter via ctx_arg1/ctx_arg2"
ip link set lo up 2>/dev/null || fail "could not bring up loopback interface"
mkdir -p /sys/fs/cgroup/rung4a || fail "cannot create rung4a test cgroup"
ncgid=$(stat -c %i /sys/fs/cgroup/rung4a)
echo "rung4a target cgroup id: $ncgid"
mkfifo /hold9
bxdp lsm-attach /sockconn.o --global cgid="$ncgid" \
  --net-allow 127.0.0.1:18080 \
  --net-allow '[::1]:18080' \
  </hold9 >/sockconn.out 2>&1 & pid9=$!
exec 3>/hold9
sleep 1
kill -0 "$pid9" 2>/dev/null || { cat /sockconn.out; fail "rung4a socket_connect load/attach failed"; }
grep -q "^attached " /sockconn.out || { cat /sockconn.out; fail "rung4a program did not report attach"; }
# Host (root cgroup) unaffected on denied destinations.
[ "$(bxdp connect-probe 127.0.0.1:18081)" = "ALLOW" ] || fail "host connect denied (rung4a leaked outside cgroup)"
nres=$(sh -c 'echo $$ > /sys/fs/cgroup/rung4a/cgroup.procs
  p1=$(bxdp connect-probe 127.0.0.1:18080)
  p2=$(bxdp connect-probe 127.0.0.1:18081)
  p3=$(bxdp connect-probe 127.0.0.2:18080)
  p4=$(bxdp connect-probe "[::1]:18080")
  p5=$(bxdp connect-probe "[::1]:18081")
  p6=$(bxdp connect-probe unix:/nonexistent_lsm_sock)
  echo "V4OK=$p1 V4P=$p2 V4A=$p3 V6OK=$p4 V6P=$p5 UX=$p6"')
echo "inside cgroup: $nres"
echo x >&3; exec 3>&-
sleep 1
kill -0 "$pid9" 2>/dev/null && kill "$pid9" 2>/dev/null
nwant="V4OK=ALLOW V4P=DENY V4A=DENY V6OK=ALLOW V6P=DENY UX=DENY"
[ "$nres" = "$nwant" ] || fail "rung4a socket_connect wrong (got '$nres', want '$nwant')"

echo "# gate 12 (rung 4b: lsm/bprm_check_security) - CO-RE inode+dev pin + bpf_d_path exec allowlist"
mkdir -p /sys/fs/cgroup/rung4b /ex_allow /ex_other /ex_pin /ex_hlink /ex_swap || fail "cannot create rung4b dirs"
ecgid=$(stat -c %i /sys/fs/cgroup/rung4b)
echo "rung4b target cgroup id: $ecgid"
# Name each busybox copy `true` so busybox dispatches the `true` applet by argv[0] basename.
cp /bin/busybox /ex_allow/true
cp /bin/busybox /ex_other/true
cp /bin/busybox /ex_pin/true
ln /ex_pin/true /ex_hlink/true
cp /bin/busybox /ex_swap/true
mkfifo /hold10
bxdp lsm-attach /bprm.o --global cgid="$ecgid" \
  --exec-allow /ex_allow \
  --exec-allow pin:/ex_pin/true \
  </hold10 >/bprm.out 2>&1 & pid10=$!
exec 3>/hold10
sleep 1
kill -0 "$pid10" 2>/dev/null || { cat /bprm.out; fail "rung4b bprm_check_security load/attach failed"; }
grep -q "^attached " /bprm.out || { cat /bprm.out; fail "rung4b program did not report attach"; }
# Host (root cgroup) unaffected on denied binaries.
/ex_other/true || fail "host exec denied (rung4b leaked outside cgroup)"
eres1=$(sh -c 'echo $$ > /sys/fs/cgroup/rung4b/cgroup.procs
  if /ex_allow/true 2>/dev/null; then p1=ALLOW; else p1=DENY; fi
  if /ex_other/true 2>/dev/null; then p2=ALLOW; else p2=DENY; fi
  if /ex_pin/true 2>/dev/null; then p3=ALLOW; else p3=DENY; fi
  if /ex_hlink/true 2>/dev/null; then p4=ALLOW; else p4=DENY; fi
  echo "PATH=$p1 OTHER=$p2 PIN=$p3 HLINK=$p4"')
# Swap /ex_pin/true with a different inode at the exact same path -> pinned rule must DENY!
mv /ex_swap/true /ex_pin/true
eres2=$(sh -c 'echo $$ > /sys/fs/cgroup/rung4b/cgroup.procs
  if /ex_pin/true 2>/dev/null; then p5=ALLOW; else p5=DENY; fi
  echo "SWAP=$p5"')
eres="$eres1 $eres2"
echo "inside cgroup: $eres"
echo x >&3; exec 3>&-
sleep 1
kill -0 "$pid10" 2>/dev/null && kill "$pid10" 2>/dev/null
ewant="PATH=ALLOW OTHER=DENY PIN=ALLOW HLINK=ALLOW SWAP=DENY"
[ "$eres" = "$ewant" ] || fail "rung4b bprm_check_security wrong (got '$eres', want '$ewant')"

echo "# gate 13 (rung 4c: lsm/path_unlink) - dir bpf_d_path + dentry->d_name.name probe_read_kernel_str + bounded matcher"
mkdir -p /sys/fs/cgroup/rung4c /u_work/ro || fail "cannot create rung4c dirs"
ucgid=$(stat -c %i /sys/fs/cgroup/rung4c)
echo "rung4c target cgroup id: $ucgid"
echo x > /u_work/del_ok
echo x > /u_work/ro/stay
echo x > /u_work/ro/host_del
echo x > /u_work/important.keep
echo x > /u_work/prot_db.txt
echo x > /u_root_del
echo x > /u_root_stay
mkfifo /hold11
bxdp lsm-attach /pathunlink.o --global cgid="$ucgid" --global write_default_deny=1 \
  --fs-rule subtree:write:/u_work \
  --fs-rule subtree:read:/u_work/ro \
  --fs-rule postfix:deny:.keep \
  --fs-rule star:deny:prot*.txt \
  --fs-rule subtree:write:/u_root_del \
  </hold11 >/pathunlink.out 2>&1 & pid11=$!
exec 3>/hold11
_w=0
while [ $_w -lt 20 ]; do
  grep -q "^attached " /pathunlink.out 2>/dev/null && break
  kill -0 "$pid11" 2>/dev/null || { cat /pathunlink.out; fail "rung4c path_unlink load/attach failed"; }
  sleep 1
  _w=$((_w + 1))
done
grep -q "^attached " /pathunlink.out || { cat /pathunlink.out; fail "rung4c program did not report attach"; }
# Host (root cgroup) unaffected on denied unlinks.
rm /u_work/ro/host_del || fail "host unlink denied (rung4c leaked outside cgroup)"
ures=$(sh -c 'echo $$ > /sys/fs/cgroup/rung4c/cgroup.procs
  if rm /u_work/del_ok 2>/dev/null; then p1=ALLOW; else p1=DENY; fi
  if rm /u_work/ro/stay 2>/dev/null; then p2=ALLOW; else p2=DENY; fi
  if rm /u_work/important.keep 2>/dev/null; then p3=ALLOW; else p3=DENY; fi
  if rm /u_work/prot_db.txt 2>/dev/null; then p4=ALLOW; else p4=DENY; fi
  if rm /u_root_del 2>/dev/null; then p5=ALLOW; else p5=DENY; fi
  if rm /u_root_stay 2>/dev/null; then p6=ALLOW; else p6=DENY; fi
  echo "WOK=$p1 RO=$p2 KEEP=$p3 STAR=$p4 ROOTOK=$p5 ROOTDENY=$p6"')
echo "inside cgroup: $ures"
echo x >&3; exec 3>&-
sleep 1
kill -0 "$pid11" 2>/dev/null && kill "$pid11" 2>/dev/null
uwant="WOK=ALLOW RO=DENY KEEP=DENY STAR=DENY ROOTOK=ALLOW ROOTDENY=DENY"
[ "$ures" = "$uwant" ] || fail "rung4c path_unlink wrong (got '$ures', want '$uwant')"

echo "# gate 14 (rung 4d: lsm/path_mkdir + lsm/path_chmod) - dir+dentry reuse and path-only write hooks"
mkdir -p /sys/fs/cgroup/rung4d_mc /p_work/ro || fail "cannot create rung4d_mc dirs"
mccgid=$(stat -c %i /sys/fs/cgroup/rung4d_mc)
echo x > /p_work/f_ok
echo x > /p_work/ro/f_ro
echo x > /p_work/x.keep
mkfifo /hold12 /hold13
bxdp lsm-attach /pathmkdir.o --global cgid="$mccgid" --global write_default_deny=1 \
  --fs-rule subtree:write:/p_work \
  --fs-rule subtree:read:/p_work/ro \
  </hold12 >/pathmkdir.out 2>&1 & pid12=$!
exec 3>/hold12
bxdp lsm-attach /pathchmod.o --global cgid="$mccgid" --global write_default_deny=1 \
  --fs-rule subtree:write:/p_work \
  --fs-rule subtree:read:/p_work/ro \
  --fs-rule postfix:deny:.keep \
  </hold13 >/pathchmod.out 2>&1 & pid13=$!
exec 4>/hold13
_w=0
while [ $_w -lt 20 ]; do
  grep -q "^attached " /pathmkdir.out 2>/dev/null && grep -q "^attached " /pathchmod.out 2>/dev/null && break
  kill -0 "$pid12" 2>/dev/null || { cat /pathmkdir.out; fail "rung4d path_mkdir load/attach failed"; }
  kill -0 "$pid13" 2>/dev/null || { cat /pathchmod.out; fail "rung4d path_chmod load/attach failed"; }
  sleep 1
  _w=$((_w + 1))
done
grep -q "^attached " /pathmkdir.out || { cat /pathmkdir.out; fail "rung4d path_mkdir did not report attach"; }
grep -q "^attached " /pathchmod.out || { cat /pathchmod.out; fail "rung4d path_chmod did not report attach"; }
mcres=$(sh -c 'echo $$ > /sys/fs/cgroup/rung4d_mc/cgroup.procs
  if mkdir /p_work/sub_ok 2>/dev/null; then p1=ALLOW; else p1=DENY; fi
  if mkdir /p_work/ro/sub_no 2>/dev/null; then p2=ALLOW; else p2=DENY; fi
  if chmod 600 /p_work/f_ok 2>/dev/null; then p3=ALLOW; else p3=DENY; fi
  if chmod 600 /p_work/ro/f_ro 2>/dev/null; then p4=ALLOW; else p4=DENY; fi
  if chmod 600 /p_work/x.keep 2>/dev/null; then p5=ALLOW; else p5=DENY; fi
  echo "MKOK=$p1 MKRO=$p2 CHOK=$p3 CHRO=$p4 CHKEEP=$p5"')
echo "inside cgroup: $mcres"
echo x >&3; exec 3>&-
echo x >&4; exec 4>&-
sleep 1
kill -0 "$pid12" 2>/dev/null && kill "$pid12" 2>/dev/null
kill -0 "$pid13" 2>/dev/null && kill "$pid13" 2>/dev/null
mcwant="MKOK=ALLOW MKRO=DENY CHOK=ALLOW CHRO=DENY CHKEEP=DENY"
[ "$mcres" = "$mcwant" ] || fail "rung4d path_mkdir/path_chmod wrong (got '$mcres', want '$mcwant')"

echo "# gate 15 (rung 4d: lsm/path_rename) - dual-endpoint ctx_arg0..3 write mediation"
mkdir -p /sys/fs/cgroup/rung4d_rn /r_work/ro || fail "cannot create rung4d_rn dirs"
rncgid=$(stat -c %i /sys/fs/cgroup/rung4d_rn)
echo x > /r_work/a
echo x > /r_work/ro/src
echo x > /r_work/ro/host_src
mkfifo /hold14
bxdp lsm-attach /pathrename.o --global cgid="$rncgid" --global write_default_deny=1 \
  --fs-rule subtree:write:/r_work \
  --fs-rule subtree:read:/r_work/ro \
  --fs-rule postfix:deny:.keep \
  </hold14 >/pathrename.out 2>&1 & pid14=$!
exec 3>/hold14
_w=0
while [ $_w -lt 25 ]; do
  grep -q "^attached " /pathrename.out 2>/dev/null && break
  kill -0 "$pid14" 2>/dev/null || { cat /pathrename.out; fail "rung4d path_rename load/attach failed (verifier log above)"; }
  sleep 1
  _w=$((_w + 1))
done
grep -q "^attached " /pathrename.out || { cat /pathrename.out; fail "rung4d path_rename did not report attach"; }
mv /r_work/ro/host_src /r_work/ro/host_dst || fail "host rename denied (rung4d leaked outside cgroup)"
rnres=$(sh -c 'echo $$ > /sys/fs/cgroup/rung4d_rn/cgroup.procs
  if mv /r_work/a /r_work/b 2>/dev/null; then p1=ALLOW; else p1=DENY; fi
  if mv /r_work/ro/src /r_work/moved_out 2>/dev/null; then p2=ALLOW; else p2=DENY; fi
  if mv /r_work/b /r_work/ro/moved_in 2>/dev/null; then p3=ALLOW; else p3=DENY; fi
  if mv /r_work/b /r_work/secret.keep 2>/dev/null; then p4=ALLOW; else p4=DENY; fi
  echo "WW=$p1 ROW=$p2 WRO=$p3 WKEEP=$p4"')
echo "inside cgroup: $rnres"
echo x >&3; exec 3>&-
sleep 1
kill -0 "$pid14" 2>/dev/null && kill "$pid14" 2>/dev/null
rnwant="WW=ALLOW ROW=DENY WRO=DENY WKEEP=DENY"
[ "$rnres" = "$rnwant" ] || fail "rung4d path_rename wrong (got '$rnres', want '$rnwant')"

echo "# gate 16 (rung 5a: ScopeMeta enforce+observe + ancestor resolve_scope + 304B AuditRecord RingBuf)"
mkdir -p /sys/fs/cgroup/rung5a_enf/child /sys/fs/cgroup/rung5a_obs /a_work/secret || fail "cannot create rung5a dirs"
ecgid=$(stat -c %i /sys/fs/cgroup/rung5a_enf)
echcgid=$(stat -c %i /sys/fs/cgroup/rung5a_enf/child)
ocgid=$(stat -c %i /sys/fs/cgroup/rung5a_obs)
echo "rung5a scopes: enforce=$ecgid child=$echcgid observe=$ocgid"
echo ok > /a_work/ok
echo secret > /a_work/secret/key
mkfifo /hold15
bxdp lsm-attach /fsaudit.o --drain-audit \
  --scope "$ecgid":enforce:2 \
  --scope-rule "$ecgid":subtree:write:/a_work \
  --scope-rule "$ecgid":subtree:deny:/a_work/secret \
  --scope "$ocgid":observe:2 \
  --scope-rule "$ocgid":subtree:write:/a_work \
  --scope-rule "$ocgid":subtree:deny:/a_work/secret \
  </hold15 >/audit.out 2>&1 & pid15=$!
exec 7>/hold15
_w=0
while [ $_w -lt 25 ]; do
  grep -q "^attached " /audit.out 2>/dev/null && break
  kill -0 "$pid15" 2>/dev/null || { cat /audit.out; fail "rung5a fsaudit load/attach failed"; }
  sleep 1; _w=$((_w + 1))
done
grep -q "^attached " /audit.out || { cat /audit.out; fail "rung5a fsaudit did not report attach"; }
# Host (unmanaged) stays unaffected and emits no audit events.
cat /a_work/secret/key >/dev/null || fail "host read denied under rung5a"
echo h > /a_host_ok || fail "host write denied under rung5a"
# Probe enforce direct, enforce descendant child, and observe shadow mode (no >/dev/null inside write_default_deny!).
aures=$(sh -c '
  r1=$(sh -c "echo \$\$ > /sys/fs/cgroup/rung5a_enf/cgroup.procs
    if read _ < /a_work/ok; then p1=ALLOW; else p1=DENY; fi
    if read _ < /a_work/secret/key; then p2=ALLOW; else p2=DENY; fi
    echo \"EOK=\$p1 ESECD=\$p2\"")
  r2=$(sh -c "echo \$\$ > /sys/fs/cgroup/rung5a_enf/child/cgroup.procs
    if echo w > /a_unlisted_enf; then p3=ALLOW; else p3=DENY; fi
    echo \"ECHW=\$p3\"")
  r3=$(sh -c "echo \$\$ > /sys/fs/cgroup/rung5a_obs/cgroup.procs
    if read _ < /a_work/secret/key; then p4=ALLOW; else p4=DENY; fi
    if echo w > /a_unlisted_obs; then p5=ALLOW; else p5=DENY; fi
    echo \"OSEC=\$p4 OW=\$p5\"")
  echo "$r1 $r2 $r3"')
echo "inside cgroups: $aures"
echo x >&7; exec 7>&-
_w=0
while [ $_w -lt 10 ]; do
  kill -0 "$pid15" 2>/dev/null || break
  sleep 1; _w=$((_w + 1))
done
kill -0 "$pid15" 2>/dev/null && kill "$pid15" 2>/dev/null
grep "^AUDIT " /audit.out || true
auwant="EOK=ALLOW ESECD=DENY ECHW=DENY OSEC=ALLOW OW=ALLOW"
[ "$aures" = "$auwant" ] || fail "rung5a verdicts wrong (got '$aures', want '$auwant')"
grep -q "^AUDIT op=file_open decision=denied access=read errno=-13 cgid=$ecgid exec_cgid=$ecgid .* ts_ok=1 target=/a_work/secret/key$" /audit.out || { cat /audit.out; fail "missing enforce read audit record"; }
grep -q "^AUDIT op=file_open decision=denied access=write errno=-13 cgid=$ecgid exec_cgid=$echcgid .* ts_ok=1 target=/a_unlisted_enf$" /audit.out || { cat /audit.out; fail "missing enforce child write audit record"; }
grep -q "^AUDIT op=file_open decision=observed access=read errno=0 cgid=$ocgid exec_cgid=$ocgid .* ts_ok=1 target=/a_work/secret/key$" /audit.out || { cat /audit.out; fail "missing observe read audit record"; }
grep -q "^AUDIT op=file_open decision=observed access=write errno=0 cgid=$ocgid exec_cgid=$ocgid .* ts_ok=1 target=/a_unlisted_obs$" /audit.out || { cat /audit.out; fail "missing observe write audit record"; }
grep -q "target=/a_work/ok$" /audit.out && { cat /audit.out; fail "unexpected audit for allowed open"; }
grep -q "target=/a_host_ok$" /audit.out && { cat /audit.out; fail "unexpected audit for host open"; }

echo "# gate 17 (rung 5b: unified 7-hook bee_lsm.o) - ONE ELF sharing maps + audit_rb across all 7 LSM hooks"
mkdir -p /sys/fs/cgroup/rung5b_enf /sys/fs/cgroup/rung5b_obs /b_work/ro /b_ex_ok /b_ex_no || fail "cannot create rung5b dirs"
becgid=$(stat -c %i /sys/fs/cgroup/rung5b_enf)
bocgid=$(stat -c %i /sys/fs/cgroup/rung5b_obs)
echo "rung5b unified scopes: enforce=$becgid observe=$bocgid"
cp /bin/busybox /b_ex_ok/true; cp /bin/busybox /b_ex_no/true
echo x > /b_work/del_ok; echo x > /b_work/ro/stay; echo x > /b_work/ch_ok; echo x > /b_work/mv_a; echo x > /b_unlisted_f
mkfifo /hold16
# flags=3 => FLAG_NET_ENFORCED (1) | FLAG_FS_WRITE_DEFAULT_DENY (2)
bxdp lsm-attach /bee_lsm.o --drain-audit \
  --scope "$becgid":enforce:3 \
  --scope-rule "$becgid":subtree:write:/b_work \
  --scope-rule "$becgid":subtree:read:/b_work/ro \
  --scope-net "$becgid":127.0.0.1:18080 \
  --scope-exec "$becgid":/b_ex_ok \
  --scope-exec "$becgid":/bin \
  --scope "$bocgid":observe:3 \
  --scope-rule "$bocgid":subtree:write:/b_work \
  --scope-rule "$bocgid":subtree:read:/b_work/ro \
  --scope-net "$bocgid":127.0.0.1:18080 \
  --scope-exec "$bocgid":/b_ex_ok \
  --scope-exec "$bocgid":/bin \
  </hold16 >/bundle.out 2>&1 & pid16=$!
exec 7>/hold16
_w=0
while [ $_w -lt 30 ]; do
  grep -q "^attached 17 hooks" /bundle.out 2>/dev/null && break
  kill -0 "$pid16" 2>/dev/null || { cat /bundle.out; fail "rung5b bee_lsm.o load/attach failed"; }
  sleep 1; _w=$((_w + 1))
done
grep -q "^attached 17 hooks" /bundle.out || { cat /bundle.out; fail "rung5b did not attach all 17 hooks"; }
# Probe all 7 hooks in enforce scope + 1 shadow observe probe.
bres=$(sh -c '
  r1=$(sh -c "echo \$\$ > /sys/fs/cgroup/rung5b_enf/cgroup.procs
    if echo w >> /b_unlisted_f; then o1=ALLOW; else o1=DENY; fi
    n1=\$(bxdp connect-probe 127.0.0.1:18080)
    n2=\$(bxdp connect-probe 127.0.0.1:18081)
    if /b_ex_ok/true; then e1=ALLOW; else e1=DENY; fi
    if /b_ex_no/true; then e2=ALLOW; else e2=DENY; fi
    if rm /b_work/ro/stay; then u1=ALLOW; else u1=DENY; fi
    if mkdir /b_work/ro/sub; then m1=ALLOW; else m1=DENY; fi
    if chmod 600 /b_work/ro/stay; then c1=ALLOW; else c1=DENY; fi
    if mv /b_work/mv_a /b_work/ro/mv_b; then mv1=ALLOW; else mv1=DENY; fi
    echo \"OPEN=\$o1 NETOK=\$n1 NETNO=\$n2 EXOK=\$e1 EXNO=\$e2 UNL=\$u1 MK=\$m1 CH=\$c1 RN=\$mv1\"")
  r2=$(sh -c "echo \$\$ > /sys/fs/cgroup/rung5b_obs/cgroup.procs
    on1=\$(bxdp connect-probe 127.0.0.1:18081)
    if /b_ex_no/true; then oe1=ALLOW; else oe1=DENY; fi
    echo \"ONET=\$on1 OEX=\$oe1\"")
  echo "$r1 $r2"')
echo "unified 7-hook verdicts: $bres"
echo x >&7; exec 7>&-
_w=0
while [ $_w -lt 10 ]; do
  kill -0 "$pid16" 2>/dev/null || break
  sleep 1; _w=$((_w + 1))
done
kill -0 "$pid16" 2>/dev/null && kill "$pid16" 2>/dev/null
grep "^AUDIT " /bundle.out || true
bwant="OPEN=DENY NETOK=ALLOW NETNO=DENY EXOK=ALLOW EXNO=DENY UNL=DENY MK=DENY CH=DENY RN=DENY ONET=ALLOW OEX=ALLOW"
[ "$bres" = "$bwant" ] || fail "rung5b unified verdicts wrong (got '$bres', want '$bwant')"
grep -q "^AUDIT op=file_open decision=denied access=write errno=-13 cgid=$becgid .* target=/b_unlisted_f$" /bundle.out || { cat /bundle.out; fail "missing bundle file_open audit"; }
grep -q "^AUDIT op=connect decision=denied access=unknown errno=-1 cgid=$becgid .* target=127.0.0.1:18081$" /bundle.out || { cat /bundle.out; fail "missing bundle connect denied audit"; }
grep -q "^AUDIT op=exec decision=denied access=unknown errno=-13 cgid=$becgid .* target=/b_ex_no/true$" /bundle.out || { cat /bundle.out; fail "missing bundle exec denied audit"; }
grep -q "^AUDIT op=path_unlink decision=denied access=write errno=-13 cgid=$becgid .* target=/b_work/ro/stay$" /bundle.out || { cat /bundle.out; fail "missing bundle path_unlink audit"; }
grep -q "^AUDIT op=path_mkdir decision=denied access=write errno=-13 cgid=$becgid .* target=/b_work/ro/sub$" /bundle.out || { cat /bundle.out; fail "missing bundle path_mkdir audit"; }
grep -q "^AUDIT op=path_chmod decision=denied access=write errno=-13 cgid=$becgid .* target=/b_work/ro/stay$" /bundle.out || { cat /bundle.out; fail "missing bundle path_chmod audit"; }
grep -q "^AUDIT op=path_rename decision=denied access=write errno=-13 cgid=$becgid .* target=/b_work/ro/mv_b$" /bundle.out || { cat /bundle.out; fail "missing bundle path_rename audit"; }
grep -q "^AUDIT op=connect decision=observed access=unknown errno=0 cgid=$bocgid .* target=127.0.0.1:18081$" /bundle.out || { cat /bundle.out; fail "missing bundle connect observe audit"; }
grep -q "^AUDIT op=exec decision=observed access=unknown errno=0 cgid=$bocgid .* target=/b_ex_no/true$" /bundle.out || { cat /bundle.out; fail "missing bundle exec observe audit"; }

echo "# gate 18 (rung 5c: live stacked shadow-mode differential - Blood observe vs enforce + Rust bee-lsm / bee_common oracle)"
mkdir -p /sys/fs/cgroup/rung5c_stack /s_work/ro /s_work/secret /s_work/vault /s_work/vaults /s_ex_ok /s_ex_no || fail "cannot create rung5c dirs"
scgid=$(stat -c %i /sys/fs/cgroup/rung5c_stack)
cp /bin/busybox /s_ex_ok/true; cp /bin/busybox /s_ex_no/true
echo ok > /s_work/ok; echo ro > /s_work/ro/file.txt; echo sec > /s_work/secret/id
echo key > /s_work/app.key; echo v > /s_work/vault/data; echo vs > /s_work/vaults/data
echo tok > /s_work/tok_prod.txt; echo u > /s_unlisted_r; echo mv > /s_work/mv_a

# 18a. Stacked 7-hook shadow differential: Linux BPF trampolines run attached hooks LIFO (hlist_add_head),
# so attach Blood `enforce` FIRST (simulating an already-running authority) and Blood `observe` SECOND
# (shadow candidate runs first, logs `Observed`, returns 0, then `enforce` runs and denies!).
mkfifo /hold17a /hold17b
bxdp lsm-attach /bee_lsm.o --drain-audit \
  --scope "$scgid":enforce:3 \
  --scope-rule "$scgid":subtree:write:/s_work \
  --scope-rule "$scgid":subtree:read:/s_work/ro \
  --scope-rule "$scgid":subtree:deny:/s_work/secret \
  --scope-rule "$scgid":postfix:deny:.key \
  --scope-rule "$scgid":segment:deny:vault \
  --scope-rule "$scgid":star:deny:'tok_*.txt' \
  --scope-net "$scgid":127.0.0.1:18080 \
  --scope-exec "$scgid":/s_ex_ok --scope-exec "$scgid":/bin \
  </hold17a >/shadow_enf.out 2>&1 & pid17a=$!
exec 6>/hold17a
_w=0
while [ $_w -lt 25 ]; do
  grep -q "^attached 17 hooks" /shadow_enf.out 2>/dev/null && break
  kill -0 "$pid17a" 2>/dev/null || { cat /shadow_enf.out; fail "rung5c shadow-enforce load/attach failed"; }
  sleep 1; _w=$((_w + 1))
done
grep -q "^attached 17 hooks" /shadow_enf.out || { cat /shadow_enf.out; fail "rung5c shadow-enforce did not attach"; }

bxdp lsm-attach /bee_lsm.o --drain-audit \
  --scope "$scgid":observe:3 \
  --scope-rule "$scgid":subtree:write:/s_work \
  --scope-rule "$scgid":subtree:read:/s_work/ro \
  --scope-rule "$scgid":subtree:deny:/s_work/secret \
  --scope-rule "$scgid":postfix:deny:.key \
  --scope-rule "$scgid":segment:deny:vault \
  --scope-rule "$scgid":star:deny:'tok_*.txt' \
  --scope-net "$scgid":127.0.0.1:18080 \
  --scope-exec "$scgid":/s_ex_ok --scope-exec "$scgid":/bin \
  </hold17b >/shadow_obs.out 2>&1 6>&- & pid17b=$!
exec 7>/hold17b
_w=0
while [ $_w -lt 25 ]; do
  grep -q "^attached 17 hooks" /shadow_obs.out 2>/dev/null && break
  kill -0 "$pid17b" 2>/dev/null || { cat /shadow_obs.out; fail "rung5c shadow-observe load/attach failed"; }
  sleep 1; _w=$((_w + 1))
done
grep -q "^attached 17 hooks" /shadow_obs.out || { cat /shadow_obs.out; fail "rung5c shadow-observe did not attach"; }

s_fs_res=$(sh -c 'echo $$ > /sys/fs/cgroup/rung5c_stack/cgroup.procs
  if echo x > /s_work/ok; then v1=ALLOW; else v1=DENY; fi
  if read _ < /s_work/ro/file.txt; then v2=ALLOW; else v2=DENY; fi
  if echo x > /s_work/ro/file.txt; then v3=ALLOW; else v3=DENY; fi
  if read _ < /s_work/secret/id; then v4=ALLOW; else v4=DENY; fi
  if read _ < /s_work/app.key; then v5=ALLOW; else v5=DENY; fi
  if read _ < /s_work/vault/data; then v6=ALLOW; else v6=DENY; fi
  if read _ < /s_work/vaults/data; then v7=ALLOW; else v7=DENY; fi
  if read _ < /s_work/tok_prod.txt; then v8=ALLOW; else v8=DENY; fi
  if read _ < /s_unlisted_r; then v9=ALLOW; else v9=DENY; fi
  if echo x > /s_unlisted_w; then v10=ALLOW; else v10=DENY; fi
  _n=$(bxdp connect-probe 127.0.0.1:18081)
  /s_ex_no/true || true
  rm /s_work/ro/file.txt || true
  mkdir /s_work/ro/sub || true
  chmod 600 /s_work/ro/file.txt || true
  mv /s_work/mv_a /s_work/ro/mv_b || true
  echo "$v1 $v2 $v3 $v4 $v5 $v6 $v7 $v8 $v9 $v10"')
echo x >&7; exec 7>&-; echo x >&6; exec 6>&-
_w=0
while [ $_w -lt 10 ]; do
  kill -0 "$pid17a" 2>/dev/null || kill -0 "$pid17b" 2>/dev/null || break
  sleep 1; _w=$((_w + 1))
done
kill -0 "$pid17a" 2>/dev/null && kill "$pid17a" 2>/dev/null
kill -0 "$pid17b" 2>/dev/null && kill "$pid17b" 2>/dev/null

grep "^AUDIT " /shadow_obs.out | sed 's/decision=observed/decision=MATCH/; s/errno=0/errno=MATCH/' > /shadow_obs.norm
grep "^AUDIT " /shadow_enf.out | sed 's/decision=denied/decision=MATCH/; s/errno=-13/errno=MATCH/; s/errno=-1/errno=MATCH/' > /shadow_enf.norm
obs_cnt=$(wc -l < /shadow_obs.norm)
echo "stacked 7-hook shadow differential: $obs_cnt events (observe vs enforce)"
[ "$obs_cnt" -ge 12 ] || { cat /shadow_obs.norm; fail "too few stacked shadow events ($obs_cnt)"; }
diff -u /shadow_obs.norm /shadow_enf.norm || fail "divergence between stacked Blood observe and enforce audit streams!"
echo "stacked 7-hook shadow diff: ZERO DIVERGENCE ($obs_cnt/$obs_cnt identical events)"

# 18b. Live Rust oracle differential (when bee-rust-lsm + bee-shadow-oracle are bundled in initramfs).
if [ -x /bin/bee-shadow-oracle ] && [ -f /bee-rust-lsm ]; then
  # 18b-i. Real Rust `bee_common::matcher::fs_open_blocked` oracle vs Blood live Linux 6.18.71 FS verdicts.
  rust_fs_res=$(bee-shadow-oracle check-fs \
    --rule subtree:write:/s_work \
    --rule subtree:read:/s_work/ro \
    --rule subtree:deny:/s_work/secret \
    --rule postfix:deny:.key \
    --rule segment:deny:vault \
    --rule 'star:deny:tok_*.txt' \
    --probe W:/s_work/ok --probe R:/s_work/ro/file.txt --probe W:/s_work/ro/file.txt \
    --probe R:/s_work/secret/id --probe R:/s_work/app.key --probe R:/s_work/vault/data \
    --probe R:/s_work/vaults/data --probe R:/s_work/tok_prod.txt \
    --probe R:/s_unlisted_r --probe W:/s_unlisted_w)
  echo "rust bee_common oracle FS verdicts: $rust_fs_res"
  echo "blood live 6.18.71 FS verdicts:     $s_fs_res"
  [ "$s_fs_res" = "$rust_fs_res" ] || fail "FS verdict divergence vs Rust bee_common oracle!"

  # 18b-ii. LIVE STACKED KERNEL SHADOW MODE: UNMODIFIED Rust `bee-lsm` (enforce FIRST, existing authority)
  # + Blood `bee_lsm.o` (observe SECOND -> runs FIRST via BPF trampoline LIFO!) attached simultaneously
  # to the SAME cgroup on Linux 6.18.71!
  mkdir -p /sys/fs/cgroup/rung5c_rust || fail "cannot create rung5c_rust cgroup"
  rcgid=$(stat -c %i /sys/fs/cgroup/rung5c_rust)
  echo "live stacked shadow cgroup (Rust bee-lsm enforce + Blood observe): $rcgid"
  mkfifo /hold18a /hold18b
  bee-shadow-oracle attach-net /bee-rust-lsm "$rcgid" enforce 127.0.0.1:18080 '[::1]:18080' \
    </hold18a >/rust_bee_enf.out 2>&1 & pid18a=$!
  exec 6>/hold18a
  _w=0
  while [ $_w -lt 25 ]; do
    grep -q "^attached rust-bee-lsm" /rust_bee_enf.out 2>/dev/null && break
    kill -0 "$pid18a" 2>/dev/null || { cat /rust_bee_enf.out; fail "rung5c Rust bee-lsm load/attach failed"; }
    sleep 1; _w=$((_w + 1))
  done
  grep -q "^attached rust-bee-lsm" /rust_bee_enf.out || { cat /rust_bee_enf.out; fail "rung5c Rust bee-lsm did not attach"; }

  bxdp lsm-attach /bee_lsm.o --drain-audit \
    --scope "$rcgid":observe:1 \
    --scope-net "$rcgid":127.0.0.1:18080 \
    --scope-net "$rcgid":'[::1]:18080' \
    </hold18b >/rust_blood_obs.out 2>&1 6>&- & pid18b=$!
  exec 7>/hold18b
  _w=0
  while [ $_w -lt 25 ]; do
    grep -q "^attached 17 hooks" /rust_blood_obs.out 2>/dev/null && break
    kill -0 "$pid18b" 2>/dev/null || { cat /rust_blood_obs.out; fail "rung5c Blood observe failed"; }
    sleep 1; _w=$((_w + 1))
  done
  grep -q "^attached 17 hooks" /rust_blood_obs.out || { cat /rust_blood_obs.out; fail "rung5c Blood observe did not attach"; }

  rnet=$(sh -c 'echo $$ > /sys/fs/cgroup/rung5c_rust/cgroup.procs
    v1=$(bxdp connect-probe 127.0.0.1:18080)
    v2=$(bxdp connect-probe 127.0.0.1:18081)
    v3=$(bxdp connect-probe 127.0.0.2:18080)
    v4=$(bxdp connect-probe "[::1]:18080")
    v5=$(bxdp connect-probe "[::1]:18081")
    v6=$(bxdp connect-probe unix:/tmp/shadow_sock)
    echo "V4OK=$v1 V4P=$v2 V4A=$v3 V6OK=$v4 V6P=$v5 UX=$v6"')
  echo "live Rust-enforced + Blood-shadowed connect verdicts: $rnet"
  echo x >&7; exec 7>&-; echo x >&6; exec 6>&-
  _w=0
  while [ $_w -lt 10 ]; do
    kill -0 "$pid18a" 2>/dev/null || kill -0 "$pid18b" 2>/dev/null || break
    sleep 1; _w=$((_w + 1))
  done
  kill -0 "$pid18a" 2>/dev/null && kill "$pid18a" 2>/dev/null
  kill -0 "$pid18b" 2>/dev/null && kill "$pid18b" 2>/dev/null

  [ "$rnet" = "V4OK=ALLOW V4P=DENY V4A=DENY V6OK=ALLOW V6P=DENY UX=DENY" ] || fail "Rust bee-lsm connect verdicts unexpected ($rnet)"
  grep "^AUDIT " /rust_blood_obs.out | sed 's/decision=observed/decision=MATCH/; s/errno=0/errno=MATCH/' > /blood_net.norm
  grep "^AUDIT " /rust_bee_enf.out | sed 's/decision=denied/decision=MATCH/; s/errno=-1/errno=MATCH/' > /rust_net.norm
  echo "--- Blood observe 304B audit_rb ---"
  grep "^AUDIT " /rust_blood_obs.out || true
  echo "--- Rust bee-lsm enforce 304B AUDIT_RB ---"
  grep "^AUDIT " /rust_bee_enf.out || true
  net_cnt=$(wc -l < /rust_net.norm)
  [ "$net_cnt" -eq 4 ] || fail "expected 4 Rust connect audit records, got $net_cnt"
  diff -u /blood_net.norm /rust_net.norm || fail "DIVERGENCE between Blood observe audit_rb and Rust bee-lsm enforce AUDIT_RB!"
  echo "LIVE SHADOW DIFF (Blood bee_lsm.o observe vs Rust bee-lsm enforce): ZERO DIVERGENCE (4/4 304B AuditRecords match field-for-field including PID/TGID/target!)"
fi

echo "# gate 19 (rung 6: all 15/15 bee hooks + socket_sendmsg + dentry walk + exfiltration taint correlation)"
mkdir -p /sys/fs/cgroup/rung6_exfil /x_work/ro/dir /x_sensitive || fail "cannot create rung6 dirs"
xcgid=$(stat -c %i /sys/fs/cgroup/rung6_exfil)
echo "rung6 full-15-hook + exfil cgroup id: $xcgid"
echo ok > /x_work/ok
echo ro > /x_work/ro/f
echo secret_token > /x_sensitive/creds
mkfifo /hold19
# flags=7 => FLAG_NET_ENFORCED (1) | FLAG_FS_WRITE_DEFAULT_DENY (2) | FLAG_EXFIL_ENFORCED (4)
bxdp lsm-attach /bee_lsm.o --drain-audit \
  --scope "$xcgid":enforce:7 \
  --scope-rule "$xcgid":subtree:write:/x_work \
  --scope-rule "$xcgid":subtree:read:/x_work/ro \
  --scope-net "$xcgid":127.0.0.1:18080 \
  --scope-exfil "$xcgid":subtree:deny:/x_sensitive \
  </hold19 >/rung6.out 2>&1 & pid19=$!
exec 7>/hold19
_w=0
while [ $_w -lt 30 ]; do
  grep -q "^attached 17 hooks" /rung6.out 2>/dev/null && break
  kill -0 "$pid19" 2>/dev/null || { cat /rung6.out; fail "rung6 bee_lsm.o load/attach failed"; }
  sleep 1; _w=$((_w + 1))
done
grep -q "^attached 17 hooks" /rung6.out || { cat /rung6.out; fail "rung6 did not attach all 17 hooks"; }

# Open /x_work/ro/f read-write as fd 3 BEFORE entering the cgroup so we can test `lsm/file_truncate`
# live via `bxdp ftruncate-probe fd:3` completely independently of `lsm/file_open`.
exec 3<>/x_work/ro/f
r6res=$(sh -c 'echo $$ > /sys/fs/cgroup/rung6_exfil/cgroup.procs
  s1=$(bxdp sendto-probe 127.0.0.1:18080)
  s2=$(bxdp sendto-probe 127.0.0.1:18081)
  if rmdir /x_work/ro/dir; then rd=ALLOW; else rd=DENY; fi
  if mknod /x_work/ro/fifo p; then mk=ALLOW; else mk=DENY; fi
  if ln -s /x_work/ok /x_work/ro/sym; then sl=ALLOW; else sl=DENY; fi
  pt=$(bxdp truncate-probe /x_work/ro/f)
  ft_ok=$(bxdp ftruncate-probe /x_work/ok)
  ft_ro=$(bxdp ftruncate-probe fd:3)
  if chown 0:0 /x_work/ro/f; then co=ALLOW; else co=DENY; fi
  if ln /x_work/ro/f /x_work/hardlink_escape; then hl=ALLOW; else hl=DENY; fi
  # Exfiltration correlation: connect & sendto to allowlisted 127.0.0.1:18080 allowed BEFORE reading
  # /x_sensitive/creds, then BOTH denied with OP_EXFIL AFTER reading /x_sensitive/creds!
  c_pre=$(bxdp connect-probe 127.0.0.1:18080)
  if read _ < /x_sensitive/creds; then rd_sens=ALLOW; else rd_sens=DENY; fi
  c_post=$(bxdp connect-probe 127.0.0.1:18080)
  s_post=$(bxdp sendto-probe 127.0.0.1:18080)
  echo "SOK=$s1 SNO=$s2 RMD=$rd MKN=$mk SYM=$sl PTR=$pt FTOK=$ft_ok FTRO=$ft_ro CHW=$co LNK=$hl PRE=$c_pre SENS=$rd_sens CEX=$c_post SEX=$s_post"')
exec 3>&-
echo "rung6 15-hook + exfil verdicts: $r6res"
echo x >&7; exec 7>&-
_w=0
while [ $_w -lt 10 ]; do
  kill -0 "$pid19" 2>/dev/null || break
  sleep 1; _w=$((_w + 1))
done
kill -0 "$pid19" 2>/dev/null && kill "$pid19" 2>/dev/null
grep "^AUDIT " /rung6.out || true
r6want="SOK=ALLOW SNO=DENY RMD=DENY MKN=DENY SYM=DENY PTR=DENY FTOK=ALLOW FTRO=DENY CHW=DENY LNK=DENY PRE=ALLOW SENS=ALLOW CEX=DENY SEX=DENY"
[ "$r6res" = "$r6want" ] || fail "rung6 verdicts wrong (got '$r6res', want '$r6want')"
grep -q "^AUDIT op=sendmsg decision=denied access=unknown errno=-1 cgid=$xcgid .* target=127.0.0.1:18081$" /rung6.out || { cat /rung6.out; fail "missing rung6 sendmsg audit"; }
grep -q "^AUDIT op=path_rmdir decision=denied access=write errno=-13 cgid=$xcgid .* target=/x_work/ro/dir$" /rung6.out || { cat /rung6.out; fail "missing rung6 path_rmdir audit"; }
grep -q "^AUDIT op=path_mknod decision=denied access=write errno=-13 cgid=$xcgid .* target=/x_work/ro/fifo$" /rung6.out || { cat /rung6.out; fail "missing rung6 path_mknod audit"; }
grep -q "^AUDIT op=path_symlink decision=denied access=write errno=-13 cgid=$xcgid .* target=/x_work/ro/sym$" /rung6.out || { cat /rung6.out; fail "missing rung6 path_symlink audit"; }
grep -q "^AUDIT op=path_truncate decision=denied access=write errno=-13 cgid=$xcgid .* target=/x_work/ro/f$" /rung6.out || { cat /rung6.out; fail "missing rung6 path_truncate audit"; }
grep -q "^AUDIT op=file_truncate decision=denied access=write errno=-13 cgid=$xcgid .* target=/x_work/ro/f$" /rung6.out || { cat /rung6.out; fail "missing rung6 file_truncate audit"; }
grep -q "^AUDIT op=path_chown decision=denied access=write errno=-13 cgid=$xcgid .* target=/x_work/ro/f$" /rung6.out || { cat /rung6.out; fail "missing rung6 path_chown audit"; }
grep -q "^AUDIT op=path_link decision=denied access=write errno=-13 cgid=$xcgid .* target=/x_work/ro/f$" /rung6.out || { cat /rung6.out; fail "missing rung6 path_link source-walk audit"; }
exfil_cnt=$(grep -c "^AUDIT op=exfil decision=denied access=unknown errno=-1 cgid=$xcgid .* target=127.0.0.1:18080$" /rung6.out || true)
[ "$exfil_cnt" -eq 2 ] || { cat /rung6.out; fail "expected 2 op=exfil audit records (connect + sendmsg), got $exfil_cnt"; }

echo "# gate 20 (security hardening regressions: deep path >16 & >48, submount hardlink, observe/net-only unevaluated)"
mkdir -p /sys/fs/cgroup/rung6_sec_enf /sys/fs/cgroup/rung6_sec_obs /sys/fs/cgroup/rung6_sec_net /mnt_sub /w_only || fail "cannot create gate20 dirs"
s_enf=$(stat -c %i /sys/fs/cgroup/rung6_sec_enf)
s_obs=$(stat -c %i /sys/fs/cgroup/rung6_sec_obs)
s_net=$(stat -c %i /sys/fs/cgroup/rung6_sec_net)

# 20a. Deep directory trees: 20 levels under /deep_deny (within 48-level walk) and /ro_trap/w_only/... (18 levels)
# plus a 52-level tree (/too_deep/...) exceeding MAX_DENTRY_DEPTH=48 to test fail-closed + observe-safe handling.
d20="/deep_deny"
_i=1; while [ $_i -le 18 ]; do d20="$d20/c$_i"; _i=$((_i + 1)); done
mkdir -p "$d20" || fail "cannot create 20-level dir"

d_trap="/ro_trap/x/w_only"
_i=1; while [ $_i -le 17 ]; do d_trap="$d_trap/d$_i"; _i=$((_i + 1)); done
mkdir -p "$d_trap" || fail "cannot create trap dir"

d52="/too_deep"
_i=1; while [ $_i -le 52 ]; do d52="$d52/z$_i"; _i=$((_i + 1)); done
mkdir -p "$d52" || fail "cannot create 52-level dir"

# 20b. Submount tmpfs at /mnt_sub with read-only /mnt_sub/ro and writable /mnt_sub/rw.
mount -t tmpfs tmpfs /mnt_sub || fail "cannot mount tmpfs at /mnt_sub"
mkdir -p /mnt_sub/ro /mnt_sub/rw || fail "cannot create submount dirs"
echo protected > /mnt_sub/ro/secret_f
echo ok > /mnt_sub/rw/orig_f

mkfifo /hold20
bxdp lsm-attach /bee_lsm.o --drain-audit \
  --scope "$s_enf":enforce:2 \
  --scope-rule "$s_enf":subtree:deny:/deep_deny \
  --scope-rule "$s_enf":subtree:write:/w_only \
  --scope-rule "$s_enf":subtree:write:/mnt_sub \
  --scope-rule "$s_enf":subtree:read:/mnt_sub/ro \
  --scope "$s_obs":observe:2 \
  --scope-rule "$s_obs":subtree:deny:/deep_deny \
  --scope "$s_net":enforce:1 \
  --scope-net "$s_net":127.0.0.1:18080 \
  </hold20 >/gate20.out 2>&1 & pid20=$!
exec 7>/hold20
_w=0
while [ $_w -lt 30 ]; do
  grep -q "^attached 17 hooks" /gate20.out 2>/dev/null && break
  kill -0 "$pid20" 2>/dev/null || { cat /gate20.out; fail "gate20 bee_lsm.o load/attach failed"; }
  sleep 1; _w=$((_w + 1))
done
grep -q "^attached 17 hooks" /gate20.out || { cat /gate20.out; fail "gate20 did not attach all 17 hooks"; }

g20res=$(D20="$d20" DTRAP="$d_trap" D52="$d52" sh -c '
  r_enf=$(sh -c "echo \$\$ > /sys/fs/cgroup/rung6_sec_enf/cgroup.procs
    if mknod \"\$D20/p\" p; then a1=ALLOW; else a1=DENY; fi
    if mknod \"\$DTRAP/p\" p; then a2=ALLOW; else a2=DENY; fi
    if mknod \"\$D52/p_enf\" p; then a3=ALLOW; else a3=DENY; fi
    if ln /mnt_sub/ro/secret_f /mnt_sub/rw/escape; then a4=ALLOW; else a4=DENY; fi
    if ln /mnt_sub/rw/orig_f /mnt_sub/rw/ok_link; then a5=ALLOW; else a5=DENY; fi
    echo \"DEEP=\$a1 TRAP=\$a2 OVER48=\$a3 SUBESC=\$a4 SUBOK=\$a5\"")
  r_obs=$(sh -c "echo \$\$ > /sys/fs/cgroup/rung6_sec_obs/cgroup.procs
    if mknod \"\$D52/p_obs\" p; then o1=ALLOW; else o1=DENY; fi
    echo \"OBS52=\$o1\"")
  r_net=$(sh -c "echo \$\$ > /sys/fs/cgroup/rung6_sec_net/cgroup.procs
    if mknod \"\$D52/p_net\" p; then n1=ALLOW; else n1=DENY; fi
    echo \"NET52=\$n1\"")
  echo "$r_enf $r_obs $r_net"')
echo "gate20 security regression verdicts: $g20res"
echo x >&7; exec 7>&-
_w=0
while [ $_w -lt 10 ]; do
  kill -0 "$pid20" 2>/dev/null || break
  sleep 1; _w=$((_w + 1))
done
kill -0 "$pid20" 2>/dev/null && kill "$pid20" 2>/dev/null
grep "^AUDIT " /gate20.out || true
g20want="DEEP=DENY TRAP=DENY OVER48=DENY SUBESC=DENY SUBOK=ALLOW OBS52=ALLOW NET52=ALLOW"
[ "$g20res" = "$g20want" ] || fail "gate20 regression verdicts wrong (got '$g20res', want '$g20want')"
grep -q "^AUDIT op=path_link decision=denied access=write errno=-13 cgid=$s_enf .* target=/mnt_sub/ro/secret_f$" /gate20.out || { cat /gate20.out; fail "missing submount path_link audit with full mount prefix"; }
grep -q "^AUDIT op=path_mknod decision=observed access=unknown errno=0 cgid=$s_obs " /gate20.out || { cat /gate20.out; fail "missing observe unevaluated path_mknod audit"; }
grep -q "cgid=$s_net " /gate20.out && { cat /gate20.out; fail "unexpected FS audit in network-only scope"; }

echo "# gate 21 (17/17 bee drop-in: socket_create, socket_bind, WIRE_IFACE, FLAG_WIRE_SCOPE)"
mkdir -p /sys/fs/cgroup/g21_ord /sys/fs/cgroup/g21_wire_ok /sys/fs/cgroup/g21_wire_no || fail "cannot create gate21 cgroups"
g21_ord=$(stat -c %i /sys/fs/cgroup/g21_ord)
g21_wok=$(stat -c %i /sys/fs/cgroup/g21_wire_ok)
g21_wno=$(stat -c %i /sys/fs/cgroup/g21_wire_no)
lo_ifi=$(cat /sys/class/net/lo/ifindex)
echo "gate21 loopback interface: lo (ifindex=$lo_ifi)"

mkfifo /hold21
bxdp lsm-attach /bee_lsm.o --drain-audit \
  --scope "$g21_ord":enforce:1 \
  --scope-net "$g21_ord":127.0.0.1:18090 \
  --scope "$g21_wok":enforce:8 \
  --scope-net "$g21_wok":127.0.0.1:0 \
  --scope-wire-iface "$g21_wok":"$lo_ifi" \
  --scope "$g21_wno":enforce:8 \
  --scope-wire-iface "$g21_wno":999 \
  </hold21 >/gate21.out 2>&1 & pid21=$!
exec 7>/hold21
_w=0
while [ $_w -lt 30 ]; do
  grep -q "^attached 17 hooks" /gate21.out 2>/dev/null && break
  kill -0 "$pid21" 2>/dev/null || { cat /gate21.out; fail "gate21 bee_lsm.o load/attach failed"; }
  sleep 1; _w=$((_w + 1))
done
grep -q "^attached 17 hooks" /gate21.out || { cat /gate21.out; fail "gate21 did not attach all 17 hooks"; }

g21res=$(sh -c '
  r_ord=$(sh -c "echo \$\$ > /sys/fs/cgroup/g21_ord/cgroup.procs
    if ping -c 1 -w 1 127.0.0.1 >/dev/null 2>&1; then p1=ALLOW; else p1=DENY; fi
    if arping -U -c 1 -w 1 -I lo -s 127.0.0.1 127.0.0.1 >/dev/null 2>&1; then a1=ALLOW; else a1=DENY; fi
    b1=\$(bxdp bind-probe 127.0.0.1:18090)
    echo \"ORD_PING=\$p1 ORD_ARP=\$a1 ORD_UDP=\$b1\"")
  r_wok=$(sh -c "echo \$\$ > /sys/fs/cgroup/g21_wire_ok/cgroup.procs
    if ping -I 127.0.0.1 -c 1 -w 1 127.0.0.1 >/dev/null 2>&1; then p2=ALLOW; else p2=DENY; fi
    b2=\$(bxdp bind-probe 127.0.0.1:18091)
    echo \"WOK_PING=\$p2 WOK_UDP=\$b2\"")
  r_wno=$(sh -c "echo \$\$ > /sys/fs/cgroup/g21_wire_no/cgroup.procs
    if ping -I 127.0.0.1 -c 1 -w 1 127.0.0.1 >/dev/null 2>&1; then p3=ALLOW; else p3=DENY; fi
    echo \"WNO_PING=\$p3\"")
  echo "$r_ord $r_wok $r_wno"')
echo "gate21 17-hook Wire verdicts: $g21res"
echo x >&7; exec 7>&-
_w=0
while [ $_w -lt 10 ]; do
  kill -0 "$pid21" 2>/dev/null || break
  sleep 1; _w=$((_w + 1))
done
kill -0 "$pid21" 2>/dev/null && kill "$pid21" 2>/dev/null
grep "^AUDIT " /gate21.out || true
g21want="ORD_PING=DENY ORD_ARP=DENY ORD_UDP=ALLOW WOK_PING=ALLOW WOK_UDP=SOCK_DENY WNO_PING=DENY"
[ "$g21res" = "$g21want" ] || fail "gate21 Wire verdicts wrong (got '$g21res', want '$g21want')"
grep -q "^AUDIT op=socket_create decision=denied access=unknown errno=-1 cgid=$g21_ord .* target=fam=2:type=3$" /gate21.out || { cat /gate21.out; fail "missing ordinary-scope ping socket_create audit"; }
grep -q "^AUDIT op=socket_create decision=denied access=unknown errno=-1 cgid=$g21_ord .* target=fam=17:type=2$" /gate21.out || { cat /gate21.out; fail "missing ordinary-scope arping socket_create audit"; }
grep -q "^AUDIT op=socket_create decision=denied access=unknown errno=-1 cgid=$g21_wok .* target=fam=2:type=2$" /gate21.out || { cat /gate21.out; fail "missing Wire-scope UDP socket_create audit"; }
grep -q "^AUDIT op=socket_bind decision=denied access=unknown errno=-1 cgid=$g21_wok " /gate21.out && { cat /gate21.out; fail "unexpected socket_bind denial in allowlisted Wire scope"; }
grep -q "^AUDIT op=socket_bind decision=denied access=unknown errno=-1 cgid=$g21_wno .* target=127.0.0.1:0$" /gate21.out || { cat /gate21.out; fail "missing Wire-scope IP socket_bind audit"; }

echo "# gate 22 (Milestone 3: Blood-native LSM harness MVP - bxdp lsm-run enforce + observe + scope cleanup)"
mkdir -p /harness_secret /harness_pub || fail "cannot create gate22 dirs"
echo top_secret_flag > /harness_secret/flag
echo public_ok > /harness_pub/hello

set +e
bxdp lsm-run /bee_lsm.o --cgroup-root /sys/fs/cgroup --scope-name g22_enforce \
  --mode enforce --fs-rule subtree:deny:/harness_secret \
  -- /bin/sh -c 'cat /harness_pub/hello && cat /harness_secret/flag' >/gate22_enf.out 2>&1
g22_enf_rc=$?
bxdp lsm-run /bee_lsm.o --cgroup-root /sys/fs/cgroup --scope-name g22_observe \
  --mode observe --fs-rule subtree:deny:/harness_secret \
  -- /bin/sh -c '
    cat /harness_secret/flag || exit 1
    # The observed audit must reach stdout before this child returns.
    for attempt in 1 2 3 4 5; do
        grep -q "^AUDIT .*decision=observed .*target=/harness_secret/flag$" /gate22_obs.out && exit 0
        sleep 1
    done
    exit 2
  ' >/gate22_obs.out 2>&1
g22_obs_rc=$?
set -e
cat /gate22_enf.out
cat /gate22_obs.out
[ "$g22_enf_rc" -ne 0 ] || fail "gate22 enforce expected non-zero child exit (got 0)"
grep -q "^public_ok$" /gate22_enf.out || fail "gate22 enforce did not allow /harness_pub/hello"
grep -q "^AUDIT op=file_open decision=denied access=read errno=-13 cgid=[0-9].* target=/harness_secret/flag$" /gate22_enf.out || fail "gate22 enforce missing denied audit"
grep -q "^HARNESS cgid=[0-9].* exit=code(1) audited=1 denied=1 observed=0 scope_removed=1$" /gate22_enf.out || fail "gate22 enforce HARNESS summary wrong"
[ ! -d /sys/fs/cgroup/g22_enforce ] || fail "gate22 enforce cgroup directory was not removed"

[ "$g22_obs_rc" -eq 0 ] || fail "gate22 observe expected exit 0 (got $g22_obs_rc)"
grep -q "^top_secret_flag$" /gate22_obs.out || fail "gate22 observe did not allow reading /harness_secret/flag"
grep -q "^AUDIT op=file_open decision=observed access=read errno=0 cgid=[0-9].* target=/harness_secret/flag$" /gate22_obs.out || fail "gate22 observe missing observed audit"
grep -q "^HARNESS cgid=[0-9].* exit=code(0) audited=1 denied=0 observed=1 scope_removed=1$" /gate22_obs.out || fail "gate22 observe HARNESS summary wrong"
[ ! -d /sys/fs/cgroup/g22_observe ] || fail "gate22 observe cgroup directory was not removed"

# Exercise the actual supervised process group, not just the signal test layer.
for sig in INT TERM; do
  bxdp lsm-run /bee_lsm.o --scope-name "g22_$sig" -- /bin/sh -c 'echo $$ > /leader; exec sleep 10' >/signal.out 2>&1 &
  runner=$!
  for attempt in 1 2 3 4 5; do [ -s /leader ] && break; sleep 1; done
  [ -s /leader ] || { cat /signal.out; fail "gate22 child never started"; }
  kill -"$sig" "$runner" || fail "gate22 signal delivery failed"
  if wait "$runner"; then fail "gate22 ignored $sig"; fi
  if kill -0 "$(cat /leader)" 2>/dev/null; then fail "gate22 $sig left child running"; fi
  [ ! -d "/sys/fs/cgroup/g22_$sig" ] || fail "gate22 $sig left scope"
  rm /leader
  echo "gate22 $sig cleaned up child and scope"
done

# Pace more than one ring of opens, and check received counts independently.
bxdp lsm-run /bee_lsm.o --scope-name g22_burst --mode observe --fs-rule subtree:deny:/harness_secret \
  -- /bin/sh -c '
    i=0
    while [ "$i" -lt 1000 ]; do
      read value < /harness_secret/flag || exit 1
      i=$((i + 1))
      if [ $((i % 50)) -eq 0 ]; then sleep 0.03; fi
    done
  ' >/burst.out || fail "gate22 burst command failed"
[ "$(grep -c "^AUDIT " /burst.out)" -eq 1000 ] || fail "gate22 paced burst lost records"
grep -q '^HARNESS .* audited=1000 denied=0 observed=1000 scope_removed=1$' /burst.out || fail "gate22 burst summary"
echo "gate22 paced burst received 1000 audits"

# Both paths need a real FIFO. Keep the reader open without consuming for
# the timeout case. The closed reader exits after receiving the first line.
mkfifo /audit-pipe
for scenario in closed full; do
  if [ "$scenario" = closed ]; then
    head -n 1 </audit-pipe >/first &
  else
    sleep 10 </audit-pipe &
  fi
  reader=$!
  if bxdp lsm-run /bee_lsm.o --scope-name "g22_$scenario" --mode observe --fs-rule subtree:deny:/harness_secret \
      -- /bin/sh -c '
        echo $$ > /leader
        i=0
        while [ "$i" -lt 1500 ]; do
          read value < /harness_secret/flag || exit 1
          i=$((i + 1))
          if [ $((i % 50)) -eq 0 ]; then sleep 0.02; fi
        done
        exec sleep 5
      ' >/audit-pipe 2>/pipe.err; then fail "gate22 accepted $scenario reader"; fi
  kill "$reader" 2>/dev/null || true
  wait "$reader" 2>/dev/null || true
  cat /pipe.err
  if [ "$scenario" = closed ]; then
    grep -q '^AUDIT ' /first && grep -qi "broken pipe" /pipe.err || fail "gate22 closed pipe"
  else
    grep -qi "timed out" /pipe.err || fail "gate22 full pipe"
  fi
  [ -s /leader ] || fail "gate22 pipe child never started"
  if kill -0 "$(cat /leader)" 2>/dev/null; then fail "gate22 $scenario left child running"; fi
  [ ! -d "/sys/fs/cgroup/g22_$scenario" ] || fail "gate22 $scenario left scope"
  rm /leader
done

echo "# gate 23 (Universal eBPF Proof-of-Architecture: Phases 1-6 live on Linux $(uname -r))"
for _req in /setsockopt.o /cg_connect4.o /sleepable_loop.o /kfunc_task.o; do
  [ -f "$_req" ] || fail "gate23 missing required universal fixture $_req"
done

# 23a. Zero-compiler-change lsm/socket_setsockopt attaches and enforces SO_BINDTODEVICE denial inside g23_univ.
mkdir -p /sys/fs/cgroup/g23_univ
g23_cg=$(stat -c %i /sys/fs/cgroup/g23_univ)
mkfifo /hold23a
bxdp lsm-attach /setsockopt.o --global cgid="$g23_cg" </hold23a >/g23a.out 2>&1 & pid23a=$!
exec 5>/hold23a
sleep 1
kill -0 "$pid23a" 2>/dev/null || { cat /g23a.out; fail "gate23a setsockopt.o load/attach failed"; }
grep -q "^attached lsm/socket_setsockopt" /g23a.out || { cat /g23a.out; fail "gate23a did not report attach"; }
g23a_out_rc=0
busybox ping -I lo -c 1 -W 1 127.0.0.1 >/dev/null 2>/g23a_out.err || g23a_out_rc=$?
sh -c 'echo $$ > /sys/fs/cgroup/g23_univ/cgroup.procs; busybox ping -I lo -c 1 -W 1 127.0.0.1 >/dev/null 2>/g23a_in.err || true'
if [ "$g23a_out_rc" -eq 0 ] && ! grep -qi "Operation not permitted" /g23a_out.err; then g23a_out=ALLOW; else g23a_out="FAIL(rc=$g23a_out_rc)"; fi
if grep -qi "can't bind to interface lo: Operation not permitted" /g23a_in.err; then g23a_in=DENY; else g23a_in=ALLOW; fi
echo "gate23a: lsm/socket_setsockopt SO_BINDTODEVICE outside=$g23a_out inside=$g23a_in ($(cat /g23a_in.err))"
[ "$g23a_out" = ALLOW ] || fail "gate23a expected SO_BINDTODEVICE ALLOW (exit 0) outside cgroup (got $g23a_out)"
[ "$g23a_in" = DENY ] || fail "gate23a expected SO_BINDTODEVICE DENY inside cgroup (got $g23a_in)"
echo x >&5; exec 5>&-
wait "$pid23a" 2>/dev/null || true

# 23b. cgroup/connect4 + BTF LpmTrie CIDR allowlist (127.0.0.1/32 allowed, 127.0.0.2 denied).
mkfifo /hold23b
bxdp cgroup-attach /cg_connect4.o /sys/fs/cgroup/g23_univ --wire-cidr 127.0.0.1/32 </hold23b >/g23b.out 2>&1 & pid23b=$!
exec 6>/hold23b
sleep 1
kill -0 "$pid23b" 2>/dev/null || { cat /g23b.out; fail "gate23b cgroup/connect4 load/attach failed"; }
grep -q "^attached cgroup/connect4 " /g23b.out || { cat /g23b.out; fail "gate23b did not report cgroup attach"; }
g23_allow=$(sh -c 'echo $$ > /sys/fs/cgroup/g23_univ/cgroup.procs; bxdp connect-probe 127.0.0.1:18080 || true')
g23_deny=$(sh -c 'echo $$ > /sys/fs/cgroup/g23_univ/cgroup.procs; bxdp connect-probe 127.0.0.2:18080 || true')
echo "gate23b: cgroup/connect4 LpmTrie 127.0.0.1=$g23_allow 127.0.0.2=$g23_deny"
[ "$g23_allow" = ALLOW ] || fail "gate23b expected 127.0.0.1 ALLOW (got $g23_allow)"
[ "$g23_deny" = DENY ] || fail "gate23b expected 127.0.0.2 DENY (got $g23_deny)"
echo x >&6; exec 6>&-
wait "$pid23b" 2>/dev/null || true

# 23c. Sleepable lsm.s/file_open + InodeStorage + bpf_loop (sum 0..63 = 2016) + zero-copy ringbuf_reserve/submit.
echo probe > /g23_probe_file
mkfifo /hold23c
bxdp lsm-attach /sleepable_loop.o --global cgid="$g23_cg" --drain-ring UNIV_RB:16 </hold23c >/g23c.out 2>&1 & pid23c=$!
exec 6>/hold23c
sleep 1
kill -0 "$pid23c" 2>/dev/null || { cat /g23c.out; fail "gate23c lsm.s/file_open load/attach failed"; }
grep -q "^attached lsm.s/file_open" /g23c.out || { cat /g23c.out; fail "gate23c did not report sleepable attach"; }
sh -c 'echo $$ > /sys/fs/cgroup/g23_univ/cgroup.procs; cat /g23_probe_file >/dev/null; cat /g23_probe_file >/dev/null'
echo x >&6; exec 6>&-
wait "$pid23c" 2>/dev/null || true
cat /g23c.out
grep -q "^RING UNIV_RB 2016 1$" /g23c.out || fail "gate23c missing InodeStorage hit=1 + bpf_loop=2016 record"
grep -q "^RING UNIV_RB 2016 2$" /g23c.out || fail "gate23c missing InodeStorage hit=2 + bpf_loop=2016 record"
echo "gate23c: sleepable lsm.s/file_open + InodeStorage (1->2) + bpf_loop (2016) + zero-copy ringbuf_reserve PASS"

# 23d. Combined kfunc (bpf_task_from_pid + void bpf_task_release) + BTF InodeStorage + RingBuf proof.
mkfifo /hold23d
bxdp lsm-attach /kfunc_task.o --global cgid="$g23_cg" --drain-ring UNIV_RB:16 </hold23d >/g23d.out 2>&1 & pid23d=$!
exec 6>/hold23d
sleep 1
kill -0 "$pid23d" 2>/dev/null || { cat /g23d.out; fail "gate23d kfunc_task.o load/attach failed"; }
grep -q "^attached lsm/file_open" /g23d.out || { cat /g23d.out; fail "gate23d did not report attach"; }
sh -c 'echo $$ > /sys/fs/cgroup/g23_univ/cgroup.procs; cat /g23_probe_file >/dev/null' || fail "gate23d kfunc open failed"
echo x >&6; exec 6>&-
wait "$pid23d" 2>/dev/null || true
cat /g23d.out
grep -qE "^RING UNIV_RB [1-9][0-9]* 1$" /g23d.out || fail "gate23d missing kfunc+InodeStorage ringbuf execution proof"
echo "gate23d: kfunc bpf_task_from_pid + void bpf_task_release + InodeStorage + CgroupArray (no-BTF) PASS"

if [ -f /clang_interop.o ]; then
  bxdp test /clang_interop.o >/g23e_clang.out 2>&1 || { cat /g23e_clang.out; fail "gate23e Clang 21 BTF .maps + named .rodata interop failed"; }
  cat /g23e_clang.out
  echo "gate23e: Clang 21 BTF .maps DATASEC fixup + named .rodata MapValue live BPF_PROG_TEST_RUN PASS"
fi

# 23e. Pure-Blood BTF bindgen against live /sys/kernel/btf/vmlinux (expects >= 150 LSM hooks + struct file + kfuncs).
bxdp bindgen /sys/kernel/btf/vmlinux --struct-name file --lsm-hooks --kfunc bpf_task_ --output /g23_vmlinux.blood >/g23e.out || fail "gate23e bindgen failed"
cat /g23e.out
g23_hooks=$(grep -c "^pub const LSM_SEC_" /g23_vmlinux.blood || true)
echo "gate23e: bindgen generated $g23_hooks live kernel LSM hooks from /sys/kernel/btf/vmlinux"
[ "$g23_hooks" -ge 150 ] || fail "gate23e expected >= 150 LSM hooks from vmlinux BTF (got $g23_hooks)"
grep -q "pub struct FileFInode" /g23_vmlinux.blood || fail "gate23e missing FileFInode struct binding"
grep -q "pub fn kfunc_bpf_task_from_pid" /g23_vmlinux.blood || fail "gate23e missing kfunc_bpf_task_from_pid"
grep -q "kfunc_void_marker(\"bpf_task_release\")" /g23_vmlinux.blood || fail "gate23e missing void kfunc_bpf_task_release"
rmdir /sys/fs/cgroup/g23_univ 2>/dev/null || true

echo "RESULT: PASS rung1+2+3+4+5+6+hardening+dropin17+harness+universal23 (all 23 gates verified on Linux $(uname -r))"
poweroff -f
INIT
"$busybox" sh -n "$R/init"
chmod +x "$R/init"

( cd "$R" && find . -print0 | "$busybox" cpio --null -o -H newc 2>/dev/null ) | gzip -9 > "$out/initramfs.cpio.gz"

kvm=(); [[ -r /dev/kvm && -w /dev/kvm ]] && kvm=(-enable-kvm -cpu host)
vmlog="$out/vm.log"
rm -f "$vmlog"
set +e
timeout "${VM_TIMEOUT:-120}" qemu-system-x86_64 \
  "${kvm[@]}" -m 1024 -smp 2 -display none -monitor none -serial stdio -no-reboot \
  -kernel "$bzImage" -initrd "$out/initramfs.cpio.gz" \
  -append "console=ttyS0 lsm=bpf,capability panic=-1 loglevel=4" </dev/null | tee "$vmlog"
qstatus=${PIPESTATUS[0]}
set -e
if [[ $qstatus -ne 0 ]]; then
    echo "run-local-vm.sh: QEMU exited with status $qstatus" >&2
    exit "$qstatus"
fi
if grep -q "^RESULT: FAIL" "$vmlog" || ! grep -q "^RESULT: PASS " "$vmlog"; then
    echo "run-local-vm.sh: guest did not report RESULT: PASS (see $vmlog)" >&2
    exit 1
fi
