#!/bin/sh
# Rung 1/2 LSM kernel gate. RUN ONLY INSIDE A DISPOSABLE BPF-LSM GUEST VM.
#
# Requires: kernel built with CONFIG_BPF_LSM=y AND "bpf" present in the active LSM list
# (kernel cmdline `lsm=...,bpf` or `/sys/kernel/security/lsm` contains `bpf`), and
# /sys/kernel/btf/vmlinux readable. On a kernel without BPF-LSM, allow.o load fails closed.
#
# Gate (all must hold):
#   1. deny.o  LOADS (BPF_PROG_LOAD succeeds) => the verifier accepts an LSM prog returning -EPERM.
#      deny.o is NEVER attached: an unconditional file_open deny would brick this VM.
#   2. allow.o LOADS, ATTACHES, and DETACHES cleanly => the whole LSM load/attach/detach spine works.
#   3. While allow.o is attached, the VM stays usable (file opens still succeed).
set -eu
cd "$(dirname "$0")"

test -r /sys/kernel/btf/vmlinux || { echo "FAIL: no /sys/kernel/btf/vmlinux (need CONFIG_DEBUG_INFO_BTF)" >&2; exit 1; }
if [ -r /sys/kernel/security/lsm ]; then
    case "$(cat /sys/kernel/security/lsm)" in
        *bpf*) : ;;
        *) echo "FAIL: 'bpf' not in active LSM list ($(cat /sys/kernel/security/lsm)); boot with lsm=...,bpf" >&2; exit 1 ;;
    esac
fi

echo "# 1. verifier-accept gate: load deny-all (no attach)"
./bxdp lsm-load deny.o

echo "# 2. allow-all attach/detach gate"
# Hold bxdp's stdin open via a fifo so the link stays attached; a byte on the fifo detaches it.
# (Do NOT feed /dev/zero: it delivers a byte instantly and bxdp detaches before we can check.)
hold=$(mktemp -u); mkfifo "$hold"
out=$(mktemp)
./bxdp lsm-attach allow.o <"$hold" >"$out" 2>&1 &
pid=$!
exec 7>"$hold"   # keep the write end open so bxdp's stdin read blocks
sleep 1
kill -0 "$pid" 2>/dev/null || { cat "$out"; echo "FAIL: lsm-attach exited early (load or attach failed)" >&2; exit 1; }
grep -q "^attached " "$out" || { cat "$out"; echo "FAIL: lsm-attach did not report attach" >&2; exit 1; }

echo "# 3. liveness while attached: a file open still succeeds"
cat /proc/self/status > /dev/null || { echo "FAIL: file open blocked under allow-all" >&2; echo x >&7; exit 1; }

echo x >&7; exec 7>&-   # deliver a byte -> clean detach
wait "$pid" 2>/dev/null || true
rm -f "$hold" "$out"

echo "PASS: rung 1 LSM load/attach/detach spine verified on $(uname -m) $(uname -r)"

# --- Rung 2: scoped deny keyed on bpf_get_current_cgroup_id --------------------------------------
# scoped.o denies file_open only for tasks whose current cgroup id == the load-time global `cgid`.
# This is the first live-attachable deny, so the gate is a real deny(inside)/allow(outside) differential.
if [ -f scoped.o ] && [ -d /sys/fs/cgroup ]; then
    echo "# 5. scoped cgroup deny gate (rung 2)"
    mkdir -p /sys/fs/cgroup/rung2 2>/dev/null || { echo "FAIL: cannot create test cgroup (need cgroup2)" >&2; exit 1; }
    cgid=$(stat -c %i /sys/fs/cgroup/rung2)
    echo "target cgroup id (get_current_cgroup_id): $cgid"
    hold2=$(mktemp -u); mkfifo "$hold2"
    out2=$(mktemp)
    ./bxdp lsm-attach scoped.o --global cgid="$cgid" <"$hold2" >"$out2" 2>&1 &
    pid2=$!
    exec 8>"$hold2"
    sleep 1
    kill -0 "$pid2" 2>/dev/null || { cat "$out2"; echo "FAIL: scoped lsm-attach exited early" >&2; exit 1; }
    grep -q "^attached " "$out2" || { cat "$out2"; echo "FAIL: scoped program did not report attach" >&2; exit 1; }
    # Outside the target cgroup: open must still succeed.
    read _x < /proc/sys/kernel/ostype 2>/dev/null || { echo "FAIL: open denied outside target cgroup" >&2; echo x >&8; exit 1; }
    # Inside the target cgroup: a child joins it, then its file open must be denied (-EPERM).
    inside=$(sh -c 'echo $$ > /sys/fs/cgroup/rung2/cgroup.procs; if read _x < /proc/sys/kernel/ostype 2>/dev/null; then echo ALLOWED; else echo DENIED; fi')
    echo "inside cgroup: open $inside"
    echo x >&8; exec 8>&-
    wait "$pid2" 2>/dev/null || true
    rm -f "$hold2" "$out2"
    [ "$inside" = DENIED ] || { echo "FAIL: scoped deny did not apply inside target cgroup (got $inside)" >&2; exit 1; }
    echo "PASS: rung 2 scoped cgroup deny verified (deny inside, allow outside)"
fi

# --- Rung 2, helper 2: subtree deny keyed on bpf_get_current_ancestor_cgroup_id -----------------
# ancestor.o denies a target cgroup AND all its descendants, by matching the ancestor at a fixed level.
if [ -f ancestor.o ] && [ -d /sys/fs/cgroup ]; then
    echo "# 6. subtree (ancestor) cgroup deny gate (rung 2, helper 2)"
    mkdir -p /sys/fs/cgroup/rung2b/child 2>/dev/null || { echo "FAIL: cannot create nested cgroup" >&2; exit 1; }
    anc=$(stat -c %i /sys/fs/cgroup/rung2b)
    echo "target ancestor cgroup id (level 1): $anc"
    hold3=$(mktemp -u); mkfifo "$hold3"
    out3=$(mktemp)
    ./bxdp lsm-attach ancestor.o --global anc_level=1 --global anc_cgid="$anc" <"$hold3" >"$out3" 2>&1 &
    pid3=$!
    exec 9>"$hold3"
    sleep 1
    kill -0 "$pid3" 2>/dev/null || { cat "$out3"; echo "FAIL: ancestor lsm-attach exited early" >&2; exit 1; }
    grep -q "^attached " "$out3" || { cat "$out3"; echo "FAIL: ancestor program did not report attach" >&2; exit 1; }
    # Outside the subtree (root cgroup): ancestor at level 1 does not exist -> allowed.
    read _x < /proc/sys/kernel/ostype 2>/dev/null || { echo "FAIL: open denied outside target subtree" >&2; echo x >&9; exit 1; }
    # Inside a DESCENDANT (child of the target): own cgroup id != target, but ancestor at level 1 is -> denied.
    inside=$(sh -c 'echo $$ > /sys/fs/cgroup/rung2b/child/cgroup.procs; if read _x < /proc/sys/kernel/ostype 2>/dev/null; then echo ALLOWED; else echo DENIED; fi')
    echo "inside descendant cgroup: open $inside"
    echo x >&9; exec 9>&-
    wait "$pid3" 2>/dev/null || true
    rm -f "$hold3" "$out3"
    [ "$inside" = DENIED ] || { echo "FAIL: subtree deny did not apply to a descendant (got $inside)" >&2; exit 1; }
    echo "PASS: rung 2 subtree/ancestor cgroup deny verified (deny descendant, allow outside)"
fi

# --- Context-arg rung: deny write-opens via ctx_arg0 (struct file *) + CO-RE f_flags read --------
# writeflags.o reads the hook's first argument (the struct file *), CO-RE-reads f_flags, and denies
# (-EPERM) write-mode opens while allowing read-only ones. A global policy (no cgroup scoping): the
# verdict is keyed entirely on a value reached THROUGH the context argument.
if [ -f writeflags.o ] && [ -d /sys/fs/cgroup ]; then
    echo "# 7. ctx-arg write-deny gate (context-argument access), scoped to a cgroup"
    # Scoped to a cgroup so the host stays writable (a global write-deny would brick the gate).
    # Inside the target cgroup: read-opens allowed, write-opens denied — keyed entirely on f_flags
    # read THROUGH the context argument (ctx_arg0 -> struct file *).
    mkdir -p /sys/fs/cgroup/rung2w 2>/dev/null || { echo "FAIL: cannot create write-deny cgroup" >&2; exit 1; }
    wcgid=$(stat -c %i /sys/fs/cgroup/rung2w)
    echo "write-deny target cgroup id: $wcgid"
    probe=$(mktemp); echo hello > "$probe"
    hold4=$(mktemp -u); mkfifo "$hold4"
    out4=$(mktemp)
    ./bxdp lsm-attach writeflags.o --global cgid="$wcgid" <"$hold4" >"$out4" 2>&1 &
    pid4=$!
    exec 6>"$hold4"
    sleep 1
    kill -0 "$pid4" 2>/dev/null || { cat "$out4"; echo "FAIL: write-deny lsm-attach exited early" >&2; exit 1; }
    grep -q "^attached " "$out4" || { cat "$out4"; echo "FAIL: write-deny program did not report attach" >&2; exit 1; }
    # Host (root cgroup) write still works -> policy is scoped, not global.
    echo scoped-ok > "$probe.host" 2>/dev/null || { echo "FAIL: host write denied (write-deny leaked)" >&2; echo x >&6; exit 1; }
    # A child joins the target cgroup: read-open must ALLOW, write-open must DENY.
    # NOTE: no `2>/dev/null` here — opening /dev/null for write is itself a write-open this policy
    # denies inside the cgroup, which would corrupt the read probe. Stray stderr messages are ok.
    res=$(sh -c 'echo $$ > /sys/fs/cgroup/rung2w/cgroup.procs
      if read _x < "'"$probe"'"; then r=RALLOW; else r=RDENY; fi
      if echo x > "'"$probe"'"; then w=WALLOW; else w=WDENY; fi
      echo "$r $w"')
    echo "inside cgroup: $res"
    echo x >&6; exec 6>&-
    wait "$pid4" 2>/dev/null || true
    rm -f "$hold4" "$out4" "$probe" "$probe.host"
    [ "$res" = "RALLOW WDENY" ] || { echo "FAIL: ctx-arg write-deny wrong (got '$res', want 'RALLOW WDENY')" >&2; exit 1; }
    echo "PASS: ctx-arg write-deny verified (read-open allowed, write-open denied, scoped to cgroup)"
fi

# --- Field-address rung: deny write-opens via &file->f_flags (CO-RE field address) + probe_read ---
# writeaddr.o is the address-of twin of writeflags.o: the mode bits come from probe_read_u32 of
# FileFlags.addr(file) = file + the load-time CO-RE byte offset of f_flags, instead of the fused
# FileFlags.read(file). A correct field-address relocation makes it behave byte-for-byte like gate 7.
# This is the prerequisite primitive for bpf_d_path (which needs &file->f_path).
if [ -f writeaddr.o ] && [ -d /sys/fs/cgroup ]; then
    echo "# 8. field-address write-deny gate (&file->f_flags + probe_read), scoped to a cgroup"
    mkdir -p /sys/fs/cgroup/rung2a 2>/dev/null || { echo "FAIL: cannot create field-address cgroup" >&2; exit 1; }
    acgid=$(stat -c %i /sys/fs/cgroup/rung2a)
    echo "field-address target cgroup id: $acgid"
    aprobe=$(mktemp); echo hello > "$aprobe"
    hold5=$(mktemp -u); mkfifo "$hold5"
    out5=$(mktemp)
    ./bxdp lsm-attach writeaddr.o --global cgid="$acgid" <"$hold5" >"$out5" 2>&1 &
    pid5=$!
    exec 5>"$hold5"
    sleep 1
    kill -0 "$pid5" 2>/dev/null || { cat "$out5"; echo "FAIL: field-address lsm-attach exited early" >&2; exit 1; }
    grep -q "^attached " "$out5" || { cat "$out5"; echo "FAIL: field-address program did not report attach" >&2; exit 1; }
    echo scoped-ok > "$aprobe.host" 2>/dev/null || { echo "FAIL: host write denied (field-address write-deny leaked)" >&2; echo x >&5; exit 1; }
    ares=$(sh -c 'echo $$ > /sys/fs/cgroup/rung2a/cgroup.procs
      if read _x < "'"$aprobe"'"; then r=RALLOW; else r=RDENY; fi
      if echo x > "'"$aprobe"'"; then w=WALLOW; else w=WDENY; fi
      echo "$r $w"')
    echo "inside cgroup: $ares"
    echo x >&5; exec 5>&-
    wait "$pid5" 2>/dev/null || true
    rm -f "$hold5" "$out5" "$aprobe" "$aprobe.host"
    [ "$ares" = "RALLOW WDENY" ] || { echo "FAIL: field-address write-deny wrong (got '$ares', want 'RALLOW WDENY') — &file->f_flags relocation failed" >&2; exit 1; }
    echo "PASS: field-address write-deny verified (&file->f_flags + probe_read matches the fused read)"
fi

# --- bpf_d_path rung: deny opens whose real resolved path is >= a length threshold ---------------
# bypath.o feeds &file->f_path (a CO-RE field address) to bpf_d_path, which resolves the opened file's
# mount-root-relative pathname, and denies (-EPERM) opens whose pathname length (incl NUL) >= `pathlen`.
# The new variable vs the field-address gate is the bpf_d_path helper call itself. Cgroup-scoped.
if [ -f bypath.o ] && [ -d /sys/fs/cgroup ]; then
    echo "# 9. real-path-length deny gate (bpf_d_path(&file->f_path)), scoped to a cgroup"
    mkdir -p /sys/fs/cgroup/rung2p 2>/dev/null || { echo "FAIL: cannot create d_path cgroup" >&2; exit 1; }
    pcgid=$(stat -c %i /sys/fs/cgroup/rung2p)
    echo "d_path target cgroup id: $pcgid"
    pdir=$(mktemp -d)
    pshort="$pdir/s"
    plong="$pdir/this_is_a_long_filename_that_exceeds_the_dpath_length_threshold"
    echo short > "$pshort"; echo long > "$plong"
    # Threshold between the two resolved-path lengths: short path + a margin smaller than the gap.
    slen=$(printf %s "$pshort" | wc -c); thr=$((slen + 10))
    hold6=$(mktemp -u); mkfifo "$hold6"
    out6=$(mktemp)
    ./bxdp lsm-attach bypath.o --global cgid="$pcgid" --global pathlen="$thr" <"$hold6" >"$out6" 2>&1 &
    pid6=$!
    exec 4>"$hold6"
    sleep 1
    kill -0 "$pid6" 2>/dev/null || { cat "$out6"; echo "FAIL: d_path lsm-attach exited early (verifier may reject bpf_d_path on lsm/file_open)" >&2; exit 1; }
    grep -q "^attached " "$out6" || { cat "$out6"; echo "FAIL: d_path program did not report attach" >&2; exit 1; }
    # Host (root cgroup) can still open the long path -> policy is scoped, not global.
    read _x < "$plong" 2>/dev/null || { echo "FAIL: host open of long path denied (d_path deny leaked)" >&2; echo x >&4; exit 1; }
    pres=$(sh -c 'echo $$ > /sys/fs/cgroup/rung2p/cgroup.procs
      if read _x < "'"$pshort"'" 2>/dev/null; then s=SALLOW; else s=SDENY; fi
      if read _x < "'"$plong"'" 2>/dev/null; then l=LALLOW; else l=LDENY; fi
      echo "$s $l"')
    echo "inside cgroup: $pres"
    echo x >&4; exec 4>&-
    wait "$pid6" 2>/dev/null || true
    rm -rf "$hold6" "$out6" "$pdir"
    [ "$pres" = "SALLOW LDENY" ] || { echo "FAIL: d_path path-length deny wrong (got '$pres', want 'SALLOW LDENY') — bpf_d_path(&file->f_path) failed" >&2; exit 1; }
    echo "PASS: bpf_d_path real-path-length deny verified (short path allowed, long path denied, scoped to cgroup)"
fi

# --- Rung 3a (PerCpuArray + ByteMap): bpf_d_path into 4096B PATHBUF + byte-level read/write -----
if [ -f bypathbyte.o ] && [ -d /sys/fs/cgroup ]; then
    echo "# 10. PerCpuArray 4096B PATHBUF + path-byte deny gate (rung 3a), scoped to a cgroup"
    mkdir -p /sys/fs/cgroup/rung3a 2>/dev/null || { echo "FAIL: cannot create rung3a cgroup" >&2; exit 1; }
    bcgid=$(stat -c %i /sys/fs/cgroup/rung3a)
    echo "rung3a target cgroup id: $bcgid"
    echo ok > /a_bmap_probe
    echo secret > /z_bmap_probe
    hold7=$(mktemp -u); mkfifo "$hold7"
    out7=$(mktemp)
    ./bxdp lsm-attach bypathbyte.o --global cgid="$bcgid" --global deny_ch=122 <"$hold7" >"$out7" 2>&1 &
    pid7=$!
    exec 3>"$hold7"
    sleep 1
    kill -0 "$pid7" 2>/dev/null || { cat "$out7"; rm -f /a_bmap_probe /z_bmap_probe; echo "FAIL: rung3a lsm-attach exited early" >&2; exit 1; }
    grep -q "^attached " "$out7" || { cat "$out7"; rm -f /a_bmap_probe /z_bmap_probe; echo "FAIL: rung3a program did not report attach" >&2; exit 1; }
    read _x < /z_bmap_probe 2>/dev/null || { echo "FAIL: host open of /z_bmap_probe denied (rung3a deny leaked)" >&2; echo x >&3; rm -f /a_bmap_probe /z_bmap_probe; exit 1; }
    bres=$(sh -c 'echo $$ > /sys/fs/cgroup/rung3a/cgroup.procs
      if read _x < /a_bmap_probe 2>/dev/null; then a=AALLOW; else a=ADENY; fi
      if read _x < /z_bmap_probe 2>/dev/null; then z=ZALLOW; else z=ZDENY; fi
      echo "$a $z"')
    echo "inside cgroup: $bres"
    echo x >&3; exec 3>&-
    wait "$pid7" 2>/dev/null || true
    rm -f "$hold7" "$out7" /a_bmap_probe /z_bmap_probe
    [ "$bres" = "AALLOW ZDENY" ] || { echo "FAIL: rung3a path-byte deny wrong (got '$bres', want 'AALLOW ZDENY')" >&2; exit 1; }
    echo "PASS: rung 3a 4096B PerCpuArray ByteMap d_path/load/store verified (AALLOW ZDENY)"
fi

# --- Rung 3b (the crux): full bee-parity bounded path matcher over PATHBUF + FS_DENY + MATCH_STATE ---
if [ -f fsmatch.o ] && [ -d /sys/fs/cgroup ]; then
    echo "# 11. full bee-parity bounded path matcher gate (rung 3b), scoped to a cgroup"
    mkdir -p /sys/fs/cgroup/rung3b /m_work/ro /m_work/secret /m_work/vault /m_work/vaults 2>/dev/null || { echo "FAIL: cannot create rung3b dirs" >&2; exit 1; }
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
    hold8=$(mktemp -u); mkfifo "$hold8"
    out8=$(mktemp)
    ./bxdp lsm-attach fsmatch.o --global cgid="$mcgid" --global write_default_deny=1 \
      --fs-rule subtree:write:/m_work \
      --fs-rule subtree:read:/m_work/ro \
      --fs-rule subtree:deny:/m_work/secret \
      --fs-rule postfix:deny:.key \
      --fs-rule segment:deny:vault \
      --fs-rule star:deny:tok*.txt \
      <"$hold8" >"$out8" 2>&1 &
    pid8=$!
    exec 3>"$hold8"
    _w=0
    while [ $_w -lt 20 ]; do
      grep -q "^attached " "$out8" 2>/dev/null && break
      kill -0 "$pid8" 2>/dev/null || { cat "$out8"; rm -rf /m_work /m_unlisted "$hold8" "$out8"; echo "FAIL: rung3b lsm-attach exited early" >&2; exit 1; }
      sleep 1
      _w=$((_w + 1))
    done
    grep -q "^attached " "$out8" || { cat "$out8"; rm -rf /m_work /m_unlisted "$hold8" "$out8"; echo "FAIL: rung3b program did not report attach" >&2; exit 1; }
    read _x < /m_work/secret/id || { echo "FAIL: host read denied (rung3b leaked)" >&2; echo x >&3; rm -rf /m_work /m_unlisted "$hold8" "$out8"; exit 1; }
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
    wait "$pid8" 2>/dev/null || true
    rm -rf "$hold8" "$out8" /m_work /m_unlisted
    want="WOK RRO WRODENY SECDENY KEYDENY VLTDENY VLTSOK TOKDENY ULR ULWDENY"
    [ "$mres" = "$want" ] || { echo "FAIL: rung3b path matcher wrong (got '$mres', want '$want')" >&2; exit 1; }
    echo "PASS: rung 3b full bee-parity bounded path matcher verified (all 4 rule kinds + specificity + write-default-deny)"
fi

# --- Rung 4a (`lsm/socket_connect`): IPv4/IPv6 NetAllow egress filter via ctx_arg1/ctx_arg2 ---
if [ -f sockconn.o ] && [ -d /sys/fs/cgroup ]; then
    echo "# 12. socket_connect egress allowlist gate (rung 4a), scoped to a cgroup"
    mkdir -p /sys/fs/cgroup/rung4a 2>/dev/null || { echo "FAIL: cannot create rung4a cgroup" >&2; exit 1; }
    ncgid=$(stat -c %i /sys/fs/cgroup/rung4a)
    echo "rung4a target cgroup id: $ncgid"
    hold9=$(mktemp -u); mkfifo "$hold9"
    out9=$(mktemp)
    ./bxdp lsm-attach sockconn.o --global cgid="$ncgid" \
      --net-allow 127.0.0.1:18080 \
      --net-allow '[::1]:18080' \
      <"$hold9" >"$out9" 2>&1 &
    pid9=$!
    exec 3>"$hold9"
    sleep 1
    kill -0 "$pid9" 2>/dev/null || { cat "$out9"; rm -f "$hold9" "$out9"; echo "FAIL: rung4a lsm-attach exited early" >&2; exit 1; }
    grep -q "^attached " "$out9" || { cat "$out9"; rm -f "$hold9" "$out9"; echo "FAIL: rung4a program did not report attach" >&2; exit 1; }
    [ "$(./bxdp connect-probe 127.0.0.1:18081)" = "ALLOW" ] || { echo "FAIL: host connect denied (rung4a leaked)" >&2; echo x >&3; rm -f "$hold9" "$out9"; exit 1; }
    nres=$(sh -c 'echo $$ > /sys/fs/cgroup/rung4a/cgroup.procs
      p1=$(./bxdp connect-probe 127.0.0.1:18080)
      p2=$(./bxdp connect-probe 127.0.0.1:18081)
      p3=$(./bxdp connect-probe 127.0.0.2:18080)
      p4=$(./bxdp connect-probe "[::1]:18080")
      p5=$(./bxdp connect-probe "[::1]:18081")
      p6=$(./bxdp connect-probe unix:/nonexistent_lsm_sock)
      echo "V4OK=$p1 V4P=$p2 V4A=$p3 V6OK=$p4 V6P=$p5 UX=$p6"')
    echo "inside cgroup: $nres"
    echo x >&3; exec 3>&-
    wait "$pid9" 2>/dev/null || true
    rm -f "$hold9" "$out9"
    nwant="V4OK=ALLOW V4P=DENY V4A=DENY V6OK=ALLOW V6P=DENY UX=DENY"
    [ "$nres" = "$nwant" ] || { echo "FAIL: rung4a socket_connect wrong (got '$nres', want '$nwant')" >&2; exit 1; }
    echo "PASS: rung 4a lsm/socket_connect IPv4/IPv6 NetAllow verified ($nres)"
fi

# --- Rung 4b (`lsm/bprm_check_security`): CO-RE (i_ino, s_dev) pin + bpf_d_path exec allowlist ---
if [ -f bprm.o ] && [ -d /sys/fs/cgroup ]; then
    echo "# 13. bprm_check_security exec allowlist + inode-pin gate (rung 4b), scoped to a cgroup"
    mkdir -p /sys/fs/cgroup/rung4b /ex_allow /ex_other /ex_pin /ex_hlink /ex_swap 2>/dev/null || { echo "FAIL: cannot create rung4b dirs" >&2; exit 1; }
    ecgid=$(stat -c %i /sys/fs/cgroup/rung4b)
    echo "rung4b target cgroup id: $ecgid"
    true_bin=$(command -v true)
    cp "$true_bin" /ex_allow/true
    cp "$true_bin" /ex_other/true
    cp "$true_bin" /ex_pin/true
    ln /ex_pin/true /ex_hlink/true
    cp "$true_bin" /ex_swap/true
    hold10=$(mktemp -u); mkfifo "$hold10"
    out10=$(mktemp)
    ./bxdp lsm-attach bprm.o --global cgid="$ecgid" \
      --exec-allow /ex_allow \
      --exec-allow pin:/ex_pin/true \
      <"$hold10" >"$out10" 2>&1 &
    pid10=$!
    exec 3>"$hold10"
    sleep 1
    kill -0 "$pid10" 2>/dev/null || { cat "$out10"; rm -rf "$hold10" "$out10" /ex_allow /ex_other /ex_pin /ex_hlink /ex_swap; echo "FAIL: rung4b lsm-attach exited early" >&2; exit 1; }
    grep -q "^attached " "$out10" || { cat "$out10"; rm -rf "$hold10" "$out10" /ex_allow /ex_other /ex_pin /ex_hlink /ex_swap; echo "FAIL: rung4b program did not report attach" >&2; exit 1; }
    /ex_other/true || { echo "FAIL: host exec denied (rung4b leaked)" >&2; echo x >&3; rm -rf "$hold10" "$out10" /ex_allow /ex_other /ex_pin /ex_hlink /ex_swap; exit 1; }
    eres1=$(sh -c 'echo $$ > /sys/fs/cgroup/rung4b/cgroup.procs
      if /ex_allow/true 2>/dev/null; then p1=ALLOW; else p1=DENY; fi
      if /ex_other/true 2>/dev/null; then p2=ALLOW; else p2=DENY; fi
      if /ex_pin/true 2>/dev/null; then p3=ALLOW; else p3=DENY; fi
      if /ex_hlink/true 2>/dev/null; then p4=ALLOW; else p4=DENY; fi
      echo "PATH=$p1 OTHER=$p2 PIN=$p3 HLINK=$p4"')
    mv /ex_swap/true /ex_pin/true
    eres2=$(sh -c 'echo $$ > /sys/fs/cgroup/rung4b/cgroup.procs
      if /ex_pin/true 2>/dev/null; then p5=ALLOW; else p5=DENY; fi
      echo "SWAP=$p5"')
    eres="$eres1 $eres2"
    echo "inside cgroup: $eres"
    echo x >&3; exec 3>&-
    wait "$pid10" 2>/dev/null || true
    rm -rf "$hold10" "$out10" /ex_allow /ex_other /ex_pin /ex_hlink /ex_swap
    ewant="PATH=ALLOW OTHER=DENY PIN=ALLOW HLINK=ALLOW SWAP=DENY"
    [ "$eres" = "$ewant" ] || { echo "FAIL: rung4b bprm_check_security wrong (got '$eres', want '$ewant')" >&2; exit 1; }
    echo "PASS: rung 4b lsm/bprm_check_security CO-RE pin + path allowlist verified ($eres)"
fi

# --- Rung 4c (`lsm/path_unlink`): dir bpf_d_path + dentry->d_name.name probe_read_kernel_str + bounded matcher ---
if [ -f pathunlink.o ] && [ -d /sys/fs/cgroup ]; then
    echo "# 14. path_unlink dir+dentry write-mediation gate (rung 4c), scoped to a cgroup"
    mkdir -p /sys/fs/cgroup/rung4c /u_work/ro 2>/dev/null || { echo "FAIL: cannot create rung4c dirs" >&2; exit 1; }
    ucgid=$(stat -c %i /sys/fs/cgroup/rung4c)
    echo "rung4c target cgroup id: $ucgid"
    echo x > /u_work/del_ok
    echo x > /u_work/ro/stay
    echo x > /u_work/ro/host_del
    echo x > /u_work/important.keep
    echo x > /u_work/prot_db.txt
    echo x > /u_root_del
    echo x > /u_root_stay
    hold11=$(mktemp -u); mkfifo "$hold11"
    out11=$(mktemp)
    ./bxdp lsm-attach pathunlink.o --global cgid="$ucgid" --global write_default_deny=1 \
      --fs-rule subtree:write:/u_work \
      --fs-rule subtree:read:/u_work/ro \
      --fs-rule postfix:deny:.keep \
      --fs-rule star:deny:prot*.txt \
      --fs-rule subtree:write:/u_root_del \
      <"$hold11" >"$out11" 2>&1 &
    pid11=$!
    exec 3>"$hold11"
    _w=0
    while [ $_w -lt 20 ]; do
      grep -q "^attached " "$out11" 2>/dev/null && break
      kill -0 "$pid11" 2>/dev/null || { cat "$out11"; rm -rf "$hold11" "$out11" /u_work /u_root_del /u_root_stay; echo "FAIL: rung4c lsm-attach exited early" >&2; exit 1; }
      sleep 1
      _w=$((_w + 1))
    done
    grep -q "^attached " "$out11" || { cat "$out11"; rm -rf "$hold11" "$out11" /u_work /u_root_del /u_root_stay; echo "FAIL: rung4c program did not report attach" >&2; exit 1; }
    rm /u_work/ro/host_del || { echo "FAIL: host unlink denied (rung4c leaked)" >&2; echo x >&3; rm -rf "$hold11" "$out11" /u_work /u_root_del /u_root_stay; exit 1; }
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
    wait "$pid11" 2>/dev/null || true
    rm -rf "$hold11" "$out11" /u_work /u_root_del /u_root_stay
    uwant="WOK=ALLOW RO=DENY KEEP=DENY STAR=DENY ROOTOK=ALLOW ROOTDENY=DENY"
    [ "$ures" = "$uwant" ] || { echo "FAIL: rung4c path_unlink wrong (got '$ures', want '$uwant')" >&2; exit 1; }
    echo "PASS: rung 4c lsm/path_unlink dir+dentry probe_read_kernel_str + bounded matcher verified ($ures)"
fi

# --- Rung 4d (`lsm/path_mkdir`, `lsm/path_chmod`, `lsm/path_rename`) ---
if [ -f pathmkdir.o ] && [ -f pathchmod.o ] && [ -f pathrename.o ] && [ -d /sys/fs/cgroup ]; then
    echo "# 15. path_mkdir + path_chmod + path_rename gate (rung 4d), scoped to cgroups"
    mkdir -p /sys/fs/cgroup/rung4d_mc /p_work/ro /sys/fs/cgroup/rung4d_rn /r_work/ro 2>/dev/null || { echo "FAIL: cannot create rung4d dirs" >&2; exit 1; }
    mccgid=$(stat -c %i /sys/fs/cgroup/rung4d_mc)
    rncgid=$(stat -c %i /sys/fs/cgroup/rung4d_rn)
    echo x > /p_work/f_ok; echo x > /p_work/ro/f_ro; echo x > /p_work/x.keep
    echo x > /r_work/a; echo x > /r_work/ro/src; echo x > /r_work/ro/host_src
    hold12=$(mktemp -u); mkfifo "$hold12"; out12=$(mktemp)
    hold13=$(mktemp -u); mkfifo "$hold13"; out13=$(mktemp)
    ./bxdp lsm-attach pathmkdir.o --global cgid="$mccgid" --global write_default_deny=1 \
      --fs-rule subtree:write:/p_work --fs-rule subtree:read:/p_work/ro <"$hold12" >"$out12" 2>&1 &
    pid12=$!; exec 3>"$hold12"
    ./bxdp lsm-attach pathchmod.o --global cgid="$mccgid" --global write_default_deny=1 \
      --fs-rule subtree:write:/p_work --fs-rule subtree:read:/p_work/ro --fs-rule postfix:deny:.keep <"$hold13" >"$out13" 2>&1 &
    pid13=$!; exec 4>"$hold13"
    _w=0
    while [ $_w -lt 20 ]; do
      grep -q "^attached " "$out12" 2>/dev/null && grep -q "^attached " "$out13" 2>/dev/null && break
      kill -0 "$pid12" 2>/dev/null || { cat "$out12"; echo "FAIL: rung4d path_mkdir exited" >&2; exit 1; }
      kill -0 "$pid13" 2>/dev/null || { cat "$out13"; echo "FAIL: rung4d path_chmod exited" >&2; exit 1; }
      sleep 1; _w=$((_w + 1))
    done
    mcres=$(sh -c 'echo $$ > /sys/fs/cgroup/rung4d_mc/cgroup.procs
      if mkdir /p_work/sub_ok 2>/dev/null; then p1=ALLOW; else p1=DENY; fi
      if mkdir /p_work/ro/sub_no 2>/dev/null; then p2=ALLOW; else p2=DENY; fi
      if chmod 600 /p_work/f_ok 2>/dev/null; then p3=ALLOW; else p3=DENY; fi
      if chmod 600 /p_work/ro/f_ro 2>/dev/null; then p4=ALLOW; else p4=DENY; fi
      if chmod 600 /p_work/x.keep 2>/dev/null; then p5=ALLOW; else p5=DENY; fi
      echo "MKOK=$p1 MKRO=$p2 CHOK=$p3 CHRO=$p4 CHKEEP=$p5"')
    echo x >&3; exec 3>&-; echo x >&4; exec 4>&-
    wait "$pid12" 2>/dev/null || true; wait "$pid13" 2>/dev/null || true
    rm -rf "$hold12" "$out12" "$hold13" "$out13" /p_work
    mcwant="MKOK=ALLOW MKRO=DENY CHOK=ALLOW CHRO=DENY CHKEEP=DENY"
    [ "$mcres" = "$mcwant" ] || { echo "FAIL: rung4d path_mkdir/path_chmod wrong (got '$mcres', want '$mcwant')" >&2; exit 1; }

    hold14=$(mktemp -u); mkfifo "$hold14"; out14=$(mktemp)
    ./bxdp lsm-attach pathrename.o --global cgid="$rncgid" --global write_default_deny=1 \
      --fs-rule subtree:write:/r_work --fs-rule subtree:read:/r_work/ro --fs-rule postfix:deny:.keep <"$hold14" >"$out14" 2>&1 &
    pid14=$!; exec 3>"$hold14"
    _w=0
    while [ $_w -lt 25 ]; do
      grep -q "^attached " "$out14" 2>/dev/null && break
      kill -0 "$pid14" 2>/dev/null || { cat "$out14"; echo "FAIL: rung4d path_rename exited" >&2; exit 1; }
      sleep 1; _w=$((_w + 1))
    done
    mv /r_work/ro/host_src /r_work/ro/host_dst || { echo "FAIL: host rename denied" >&2; echo x >&3; exit 1; }
    rnres=$(sh -c 'echo $$ > /sys/fs/cgroup/rung4d_rn/cgroup.procs
      if mv /r_work/a /r_work/b 2>/dev/null; then p1=ALLOW; else p1=DENY; fi
      if mv /r_work/ro/src /r_work/moved_out 2>/dev/null; then p2=ALLOW; else p2=DENY; fi
      if mv /r_work/b /r_work/ro/moved_in 2>/dev/null; then p3=ALLOW; else p3=DENY; fi
      if mv /r_work/b /r_work/secret.keep 2>/dev/null; then p4=ALLOW; else p4=DENY; fi
      echo "WW=$p1 ROW=$p2 WRO=$p3 WKEEP=$p4"')
    echo x >&3; exec 3>&-; wait "$pid14" 2>/dev/null || true
    rm -rf "$hold14" "$out14" /r_work
    rnwant="WW=ALLOW ROW=DENY WRO=DENY WKEEP=DENY"
    [ "$rnres" = "$rnwant" ] || { echo "FAIL: rung4d path_rename wrong (got '$rnres', want '$rnwant')" >&2; exit 1; }
    echo "PASS: rung 4d path_mkdir/path_chmod ($mcres) + path_rename ($rnres) verified"
fi

# --- Rung 5a (`ScopeMeta` observe/enforce + ancestor `resolve_scope` + 304B `AuditRecord` `RingBuf`) ---
if [ -f fsaudit.o ] && [ -d /sys/fs/cgroup ]; then
    echo "# 16. ScopeMeta enforce+observe + 304B AuditRecord RingBuf gate (rung 5a)"
    mkdir -p /sys/fs/cgroup/rung5a_enf/child /sys/fs/cgroup/rung5a_obs /a_work/secret 2>/dev/null || { echo "FAIL: cannot create rung5a dirs" >&2; exit 1; }
    ecgid=$(stat -c %i /sys/fs/cgroup/rung5a_enf)
    echcgid=$(stat -c %i /sys/fs/cgroup/rung5a_enf/child)
    ocgid=$(stat -c %i /sys/fs/cgroup/rung5a_obs)
    echo ok > /a_work/ok; echo secret > /a_work/secret/key
    hold15=$(mktemp -u); mkfifo "$hold15"; out15=$(mktemp)
    ./bxdp lsm-attach fsaudit.o --drain-audit \
      --scope "$ecgid":enforce:2 --scope-rule "$ecgid":subtree:write:/a_work --scope-rule "$ecgid":subtree:deny:/a_work/secret \
      --scope "$ocgid":observe:2 --scope-rule "$ocgid":subtree:write:/a_work --scope-rule "$ocgid":subtree:deny:/a_work/secret \
      <"$hold15" >"$out15" 2>&1 &
    pid15=$!; exec 3>"$hold15"
    _w=0
    while [ $_w -lt 25 ]; do
      grep -q "^attached " "$out15" 2>/dev/null && break
      kill -0 "$pid15" 2>/dev/null || { cat "$out15"; echo "FAIL: rung5a fsaudit exited" >&2; exit 1; }
      sleep 1; _w=$((_w + 1))
    done
    cat /a_work/secret/key >/dev/null || { echo "FAIL: host read denied" >&2; echo x >&3; exit 1; }
    echo h > /a_host_ok || { echo "FAIL: host write denied" >&2; echo x >&3; exit 1; }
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
    echo x >&3; exec 3>&-; wait "$pid15" 2>/dev/null || true
    auwant="EOK=ALLOW ESECD=DENY ECHW=DENY OSEC=ALLOW OW=ALLOW"
    [ "$aures" = "$auwant" ] || { cat "$out15"; echo "FAIL: rung5a verdicts wrong (got '$aures', want '$auwant')" >&2; exit 1; }
    grep -q "^AUDIT op=file_open decision=denied access=read errno=-13 cgid=$ecgid exec_cgid=$ecgid .* ts_ok=1 target=/a_work/secret/key$" "$out15" || { cat "$out15"; echo "FAIL: missing enforce read audit" >&2; exit 1; }
    grep -q "^AUDIT op=file_open decision=denied access=write errno=-13 cgid=$ecgid exec_cgid=$echcgid .* ts_ok=1 target=/a_unlisted_enf$" "$out15" || { cat "$out15"; echo "FAIL: missing enforce child write audit" >&2; exit 1; }
    grep -q "^AUDIT op=file_open decision=observed access=read errno=0 cgid=$ocgid exec_cgid=$ocgid .* ts_ok=1 target=/a_work/secret/key$" "$out15" || { cat "$out15"; echo "FAIL: missing observe read audit" >&2; exit 1; }
    grep -q "^AUDIT op=file_open decision=observed access=write errno=0 cgid=$ocgid exec_cgid=$ocgid .* ts_ok=1 target=/a_unlisted_obs$" "$out15" || { cat "$out15"; echo "FAIL: missing observe write audit" >&2; exit 1; }
    rm -rf "$hold15" "$out15" /a_work /a_host_ok /a_unlisted_enf /a_unlisted_obs
    echo "PASS: rung 5a ScopeMeta observe/enforce + 304B AuditRecord RingBuf verified ($aures)"
fi

# --- Rung 5b/6 (multi-hook unified ELF `bee_lsm.o`: all 15/15 LSM hooks sharing ONE set of maps) ---
if [ -f bee_lsm.o ] && [ -d /sys/fs/cgroup ]; then
    echo "# 17. unified 15-hook bee_lsm.o gate (rung 5b/6)"
    mkdir -p /sys/fs/cgroup/rung5b_enf /sys/fs/cgroup/rung5b_obs /b_work/ro /b_ex_ok /b_ex_no 2>/dev/null || { echo "FAIL: cannot create rung5b dirs" >&2; exit 1; }
    becgid=$(stat -c %i /sys/fs/cgroup/rung5b_enf)
    bocgid=$(stat -c %i /sys/fs/cgroup/rung5b_obs)
    cp "$(command -v true)" /b_ex_ok/true; cp "$(command -v true)" /b_ex_no/true
    echo x > /b_work/del_ok; echo x > /b_work/ro/stay; echo x > /b_work/ch_ok; echo x > /b_work/mv_a; echo x > /b_unlisted_f
    hold16=$(mktemp -u); mkfifo "$hold16"; out16=$(mktemp)
    ./bxdp lsm-attach bee_lsm.o --drain-audit \
      --scope "$becgid":enforce:3 --scope-rule "$becgid":subtree:write:/b_work --scope-rule "$becgid":subtree:read:/b_work/ro --scope-net "$becgid":127.0.0.1:18080 --scope-exec "$becgid":/b_ex_ok --scope-exec "$becgid":/bin --scope-exec "$becgid":/usr/bin --scope-exec "$becgid":/tmp \
      --scope "$bocgid":observe:3 --scope-rule "$bocgid":subtree:write:/b_work --scope-rule "$bocgid":subtree:read:/b_work/ro --scope-net "$bocgid":127.0.0.1:18080 --scope-exec "$bocgid":/b_ex_ok --scope-exec "$bocgid":/bin --scope-exec "$bocgid":/usr/bin --scope-exec "$bocgid":/tmp \
      <"$hold16" >"$out16" 2>&1 &
    pid16=$!; exec 3>"$hold16"
    _w=0
    while [ $_w -lt 30 ]; do
      grep -q "^attached 15 hooks" "$out16" 2>/dev/null && break
      kill -0 "$pid16" 2>/dev/null || { cat "$out16"; echo "FAIL: rung5b bee_lsm.o exited" >&2; exit 1; }
      sleep 1; _w=$((_w + 1))
    done
    bres=$(sh -c '
      r1=$(sh -c "echo \$\$ > /sys/fs/cgroup/rung5b_enf/cgroup.procs
        if echo w >> /b_unlisted_f; then o1=ALLOW; else o1=DENY; fi
        n1=\$(./bxdp connect-probe 127.0.0.1:18080)
        n2=\$(./bxdp connect-probe 127.0.0.1:18081)
        if /b_ex_ok/true; then e1=ALLOW; else e1=DENY; fi
        if /b_ex_no/true; then e2=ALLOW; else e2=DENY; fi
        if rm /b_work/ro/stay; then u1=ALLOW; else u1=DENY; fi
        if mkdir /b_work/ro/sub; then m1=ALLOW; else m1=DENY; fi
        if chmod 600 /b_work/ro/stay; then c1=ALLOW; else c1=DENY; fi
        if mv /b_work/mv_a /b_work/ro/mv_b; then mv1=ALLOW; else mv1=DENY; fi
        echo \"OPEN=\$o1 NETOK=\$n1 NETNO=\$n2 EXOK=\$e1 EXNO=\$e2 UNL=\$u1 MK=\$m1 CH=\$c1 RN=\$mv1\"")
      r2=$(sh -c "echo \$\$ > /sys/fs/cgroup/rung5b_obs/cgroup.procs
        on1=\$(./bxdp connect-probe 127.0.0.1:18081)
        if /b_ex_no/true; then oe1=ALLOW; else oe1=DENY; fi
        echo \"ONET=\$on1 OEX=\$oe1\"")
      echo "$r1 $r2"')
    echo x >&3; exec 3>&-; wait "$pid16" 2>/dev/null || true
    bwant="OPEN=DENY NETOK=ALLOW NETNO=DENY EXOK=ALLOW EXNO=DENY UNL=DENY MK=DENY CH=DENY RN=DENY ONET=ALLOW OEX=ALLOW"
    [ "$bres" = "$bwant" ] || { cat "$out16"; echo "FAIL: rung5b verdicts wrong (got '$bres', want '$bwant')" >&2; exit 1; }
    grep -q "^AUDIT op=file_open decision=denied .* target=/b_unlisted_f$" "$out16" || { cat "$out16"; echo "FAIL: missing bundle file_open audit" >&2; exit 1; }
    grep -q "^AUDIT op=connect decision=denied .* target=127.0.0.1:18081$" "$out16" || { cat "$out16"; echo "FAIL: missing bundle connect audit" >&2; exit 1; }
    grep -q "^AUDIT op=exec decision=denied .* target=/b_ex_no/true$" "$out16" || { cat "$out16"; echo "FAIL: missing bundle exec audit" >&2; exit 1; }
    grep -q "^AUDIT op=path_unlink decision=denied .* target=/b_work/ro/stay$" "$out16" || { cat "$out16"; echo "FAIL: missing bundle path_unlink audit" >&2; exit 1; }
    grep -q "^AUDIT op=path_mkdir decision=denied .* target=/b_work/ro/sub$" "$out16" || { cat "$out16"; echo "FAIL: missing bundle path_mkdir audit" >&2; exit 1; }
    grep -q "^AUDIT op=path_chmod decision=denied .* target=/b_work/ro/stay$" "$out16" || { cat "$out16"; echo "FAIL: missing bundle path_chmod audit" >&2; exit 1; }
    grep -q "^AUDIT op=path_rename decision=denied .* target=/b_work/ro/mv_b$" "$out16" || { cat "$out16"; echo "FAIL: missing bundle path_rename audit" >&2; exit 1; }
    grep -q "^AUDIT op=connect decision=observed .* target=127.0.0.1:18081$" "$out16" || { cat "$out16"; echo "FAIL: missing bundle connect observe audit" >&2; exit 1; }
    grep -q "^AUDIT op=exec decision=observed .* target=/b_ex_no/true$" "$out16" || { cat "$out16"; echo "FAIL: missing bundle exec observe audit" >&2; exit 1; }
    rm -rf "$hold16" "$out16" /b_work /b_ex_ok /b_ex_no /b_unlisted_f
    echo "PASS: rung 5b unified 15-hook bee_lsm.o verified ($bres)"

    echo "# 19. rung 6 full 15-hook + sendmsg + dentry walk + exfil taint gate"
    mkdir -p /sys/fs/cgroup/rung6_exfil /x_work/ro/dir /x_sensitive 2>/dev/null || { echo "FAIL: cannot create rung6 dirs" >&2; exit 1; }
    xcgid=$(stat -c %i /sys/fs/cgroup/rung6_exfil)
    echo ok > /x_work/ok; echo ro > /x_work/ro/f; echo secret > /x_sensitive/creds
    hold19=$(mktemp -u); mkfifo "$hold19"; out19=$(mktemp)
    ./bxdp lsm-attach bee_lsm.o --drain-audit \
      --scope "$xcgid":enforce:7 \
      --scope-rule "$xcgid":subtree:write:/x_work \
      --scope-rule "$xcgid":subtree:read:/x_work/ro \
      --scope-net "$xcgid":127.0.0.1:18080 \
      --scope-exfil "$xcgid":subtree:deny:/x_sensitive \
      <"$hold19" >"$out19" 2>&1 &
    pid19=$!; exec 4>"$hold19"
    _w=0
    while [ $_w -lt 30 ]; do
      grep -q "^attached 15 hooks" "$out19" 2>/dev/null && break
      kill -0 "$pid19" 2>/dev/null || { cat "$out19"; echo "FAIL: rung6 bee_lsm.o exited" >&2; exit 1; }
      sleep 1; _w=$((_w + 1))
    done
    exec 3<>/x_work/ro/f
    r6res=$(sh -c 'echo $$ > /sys/fs/cgroup/rung6_exfil/cgroup.procs
      s1=$(./bxdp sendto-probe 127.0.0.1:18080)
      s2=$(./bxdp sendto-probe 127.0.0.1:18081)
      if rmdir /x_work/ro/dir; then rd=ALLOW; else rd=DENY; fi
      if mknod /x_work/ro/fifo p; then mk=ALLOW; else mk=DENY; fi
      if ln -s /x_work/ok /x_work/ro/sym; then sl=ALLOW; else sl=DENY; fi
      pt=$(./bxdp truncate-probe /x_work/ro/f)
      ft_ok=$(./bxdp ftruncate-probe /x_work/ok)
      ft_ro=$(./bxdp ftruncate-probe fd:3)
      if chown 0:0 /x_work/ro/f; then co=ALLOW; else co=DENY; fi
      if ln /x_work/ro/f /x_work/hardlink_escape; then hl=ALLOW; else hl=DENY; fi
      c_pre=$(./bxdp connect-probe 127.0.0.1:18080)
      if read _ < /x_sensitive/creds; then rd_sens=ALLOW; else rd_sens=DENY; fi
      c_post=$(./bxdp connect-probe 127.0.0.1:18080)
      s_post=$(./bxdp sendto-probe 127.0.0.1:18080)
      echo "SOK=$s1 SNO=$s2 RMD=$rd MKN=$mk SYM=$sl PTR=$pt FTOK=$ft_ok FTRO=$ft_ro CHW=$co LNK=$hl PRE=$c_pre SENS=$rd_sens CEX=$c_post SEX=$s_post"')
    exec 3>&-
    echo x >&4; exec 4>&-; wait "$pid19" 2>/dev/null || true
    r6want="SOK=ALLOW SNO=DENY RMD=DENY MKN=DENY SYM=DENY PTR=DENY FTOK=ALLOW FTRO=DENY CHW=DENY LNK=DENY PRE=ALLOW SENS=ALLOW CEX=DENY SEX=DENY"
    [ "$r6res" = "$r6want" ] || { cat "$out19"; echo "FAIL: rung6 verdicts wrong (got '$r6res', want '$r6want')" >&2; exit 1; }
    grep -q "^AUDIT op=sendmsg decision=denied .* target=127.0.0.1:18081$" "$out19" || { cat "$out19"; echo "FAIL: missing rung6 sendmsg audit" >&2; exit 1; }
    grep -q "^AUDIT op=path_mknod decision=denied .* target=/x_work/ro/fifo$" "$out19" || { cat "$out19"; echo "FAIL: missing rung6 path_mknod audit" >&2; exit 1; }
    grep -q "^AUDIT op=file_truncate decision=denied .* target=/x_work/ro/f$" "$out19" || { cat "$out19"; echo "FAIL: missing rung6 file_truncate audit" >&2; exit 1; }
    grep -q "^AUDIT op=path_link decision=denied .* target=/x_work/ro/f$" "$out19" || { cat "$out19"; echo "FAIL: missing rung6 path_link audit" >&2; exit 1; }
    exfil_cnt=$(grep -c "^AUDIT op=exfil decision=denied .* target=127.0.0.1:18080$" "$out19" || true)
    [ "$exfil_cnt" -eq 2 ] || { cat "$out19"; echo "FAIL: expected 2 op=exfil records, got $exfil_cnt" >&2; exit 1; }
    rm -rf "$hold19" "$out19" /x_work /x_sensitive
    echo "PASS: rung 6 15-hook + sendmsg + dentry walk + exfil taint verified ($r6res)"
fi

# --- Oracle parity (rung 1 differential) ---------------------------------------------------------
# When bee's Rust LSM object is present as $BEE_LSM_ALLOW / $BEE_LSM_DENY, repeat gates 1-2 against
# it and assert identical load/attach outcomes. Left as the differential hook for the scoring rig.
if [ -n "${BEE_LSM_ALLOW:-}" ] && [ -n "${BEE_LSM_DENY:-}" ]; then
    echo "# 4. oracle parity vs bee Rust object (TODO: wire bee loader invocation)"
fi
