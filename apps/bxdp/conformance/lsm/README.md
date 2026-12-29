# LSM-MAC enforcement hill-climb

Climbing Blood's eBPF stack from packet/tracing support to an LSM-MAC enforcer with parity to
bee's Rust LSM object (`crates/ebpf/src/main.rs` in the bee repo — the oracle). Each rung changes
**one** variable and has a single pass/fail gate. The BPF **verifier**, not the Blood compiler, is
the adversary, so the kernel gate (`guest.sh`, run in a disposable BPF-LSM VM on a pinned kernel)
is in the loop from rung 1, not bolted on at the end.

## Scoring

- **Oracle:** bee's loaded Rust LSM object. Every rung's gate is *parity with the oracle*.
- **Rig:** host `build.sh` (compile-only) → copy into a disposable BPF-LSM guest → `guest.sh`.
- **Metric:** `(hooks at Blood ≡ Rust on the fixture battery) / (total hooks)`, plus a hard binary
  gate per rung: **the kernel verifier accepted the Blood program.** A program that passes Blood's
  in-VM `preverify_insns` but the kernel rejects is a FAILED rung.

## Ladder

| Rung | One variable | Gate | Status |
|---|---|---|---|
| 0 | the harness itself | `build.sh` produces `bxdp`+objects; guest runner runs end-to-end | **DONE** (verified) |
| 1 | LSM load/attach spine (no helpers, no reads) | deny-all LOADS (verifier-accept); allow-all LOADS+ATTACHES+DETACHES; VM stays live | **DONE** (verified on a real kernel) |
| 2 | one kernel helper per rung | `get_current_cgroup_id` → `get_current_ancestor_cgroup_id` → **LSM ctx-arg access (`ctx_arg0..4`)** → **field-address CO-RE** → `bpf_d_path` → `probe_read_kernel_str` (#115); each: VM test + guest differential | **DONE** (verified on a real kernel) |
| 3 | the bounded path matcher | **3a (`ByteMap` + `PerCpuArray` + map-backed `d_path`) DONE**; **3b (all 4 bounded matchers + specificity + write-default-deny) DONE** — N/N corpus parity vs Rust in VM **and** Linux 6.18.71 verifier accepts + enforces live | **DONE** (verified on a real kernel) |
| 4 | one hook per rung | **4a (`lsm/socket_connect`)**, **4b (`lsm/bprm_check_security`)**, **4c (`lsm/path_unlink` + `probe_read_kernel_str`)**, and **4d (`lsm/path_mkdir` + `lsm/path_chmod` + dual-endpoint `lsm/path_rename` via BPF global subprograms)** ALL DONE (verified on a real kernel) | **DONE** (verified on a real kernel) |
| 5 | audit, observe/enforce, multi-hook & promotion | **5a (`ScopeMeta` observe/enforce + 304B `AuditRecord` `RingBuf`)**, **5b (unified 7-hook ELF `bee_lsm.o`)**, and **5c (live stacked shadow-mode differential vs unmodified Rust `bee-lsm` + `bee_common::matcher` oracle: ZERO divergence)** ALL DONE (18/18 Linux 6.18.71 gates) | **DONE** (verified on a real kernel) |

## Rung 1 — what landed

Library (LSM is a tracing-family load: same `BPF_RAW_TRACEPOINT_OPEN` + BTF-id attach as
fentry/fexit; only prog_type=29 and `expected_attach_type=BPF_LSM_MAC` differ, carried by a new
attach kind `3`):

- `pkg/ebpf_linux/tracing.blood` — `TraceTarget.Lsm { hook }`, `lsm/<hook>` section parsing,
  `resolve_tracing_attach` resolving `bpf_lsm_<hook>` from vmlinux BTF, `Tracing.attach` LSM arm,
  and `load_lsm` / `load_lsm_elf` entry points.
- `pkg/ebpf_linux/maps.blood` — `TracingAttach.Lsm(u32)`, `tracing_attach_raw` → kind `3`,
  and `validate_object` accepting `.Lsm` program types on the tracing load path.
- `pkg/ebpf_linux/xdp.c` — `fill_prog_attr` sets `BPF_LSM_MAC` for attach kind `3`, straight from
  the UAPI header enum (no `#define` fallback — see the bug note below for why).
- `apps/bxdp/lsm.blood` — the `file_open_allow` / `file_open_deny` fixtures.
- `apps/bxdp/main.blood` + `trace_demo.blood` — `bxdp lsm-load` (load-only; safe for deny) and
  `bxdp lsm-attach` (load+attach+hold+detach; allow-all only).

Automated (no kernel): `blood test pkg/ebpf_linux/` — 15/15 pass — covers section parsing, the
attach-kind wire contract, and `bpf_lsm_<hook>` BTF-id resolution via `SimFs`.

### Verified on a real kernel

`run-local-vm.sh` boots a throwaway qemu guest (nixpkgs Linux 6.18.68, `lsm=bpf,capability`,
`-cpu host` with KVM) and runs the gate. Result:

```
active LSMs: lockdown,capability,bpf,ima
gate 1 - deny-all lsm/file_open: verifier accepted, not attached
gate 2 - allow-all: attached lsm/file_open, held link, clean detach
gate 3 - host stays live under allow-all
RESULT: PASS rung1 (verifier-accept + load/attach/detach spine)
```

Independently cross-checked with libbpf (`bpftool prog load deny.o type lsm` → "insns processed 2",
loads clean) and `find_btf_func_id` was validated against `bpftool btf dump` on two real vmlinux
BTFs (host 7.3.x → 101433, guest 6.18 → 63096; exact matches).

### Bug the kernel gate caught (and fixed)

The first guest run failed `BPF_PROG_LOAD` with EINVAL at "0 insns processed". Root cause: the
`expected_attach_type` was 10 (`BPF_CGROUP_INET4_CONNECT`), not `BPF_LSM_MAC` (27). `BPF_LSM_MAC`
is an **enum constant, not a macro**, so a `#ifndef BPF_LSM_MAC` fallback `#define ... 10` in
`xdp.c` never saw the real value and silently shadowed it. Fixed by removing the fallback and using
the header enum directly (see the comment in `pkg/ebpf_linux/xdp.c`). Pure VM checks and offline
`verify` could not have caught this — only a real `BPF_PROG_LOAD` did.

## Rung 2 — what landed (`bpf_get_current_cgroup_id`)

The one variable: the **first kernel helper**, and with it the first *scoped* (safe-to-attach) deny.

- `pkg/ebpf/isa.blood` — `Helper.GetCurrentCgroupId`, id `80`.
- `pkg/ebpf/packet.blood` — `current_cgroup_id()` intrinsic (returns the VM-config value off-kernel).
- `pkg/ebpf/vm.blood` — `VmConfig.current_cgroup_id` + helper-dispatch arm for id `80`, so the
  in-VM interpreter models the helper for the differential.
- `compiler/asm/bpf/lower.blood` — the BPF backend lowers the no-arg `ebpf.current_cgroup_id` call
  to helper `80`. No gating change: id `80` is neither tracing-only nor GPL-only.
- `apps/bxdp/lsm.blood` — `file_open_scoped`: denies (`-EPERM`) **only** when
  `current_cgroup_id() == TargetCgroup.get()`, where `TargetCgroup` is an `ebpf.Global` patched at
  load time with `--global cgid=<id>` (default `0` ⇒ matches nothing, so it is inert until keyed).

Automated (no kernel): `blood test pkg/ebpf/` — 70/70 — exercises the helper id, the intrinsic, and
the VM dispatch. `blood check` over `pkg/ebpf/ compiler/asm/bpf/ apps/bxdp/` confirms the lowering.

### Verified on a real kernel

The qemu gate now graduates from load-only to a live **deny/allow differential** (gate 4): it makes
a fresh cgroup, reads its id with `stat -c %i` (the cgroup-v2 id is the directory inode), attaches
`scoped.o` with `--global cgid=<that id>`, then checks that a file open is **allowed** for a task in
the root cgroup and **denied** for a task that has joined the target cgroup:

```
# gate 4 (rung 2) - scoped deny: deny inside the target cgroup, allow outside
target cgroup id (get_current_cgroup_id): 32
outside cgroup: open ALLOWED (ok)
sh: can't open /proc/sys/kernel/ostype: Operation not permitted
inside cgroup: open DENIED
RESULT: PASS rung1+2 (spine + scoped cgroup deny via get_current_cgroup_id)
```

The `Operation not permitted` is the `-EPERM` from the LSM hook firing **only** for the task inside
cgroup 32 — proof the helper returns the live caller's cgroup id and the scoped verdict is real.

## Rung 2 — what landed (`bpf_get_current_ancestor_cgroup_id`)

The one variable: a **second helper** that keys on an *ancestor* cgroup at a fixed hierarchy level,
so a single id denies the target cgroup **and all of its descendants** — a subtree, not just an
exact cgroup.

- `pkg/ebpf/isa.blood` — `Helper.GetCurrentAncestorCgroupId`, id `123`.
- `pkg/ebpf/packet.blood` — `current_ancestor_cgroup_id(level)` intrinsic (one scalar arg).
- `pkg/ebpf/vm.blood` — `VmConfig.ancestor_level` / `ancestor_cgroup_id` + dispatch arm for id `123`.
- `compiler/asm/bpf/lower.blood` — a `.Call` arm lowers the one-arg `ebpf.current_ancestor_cgroup_id`
  call (level → `r1`, `call 123`, result ← `r0`).
- `compiler/asm/bpf/inline.blood` + `opt.blood` — recognize the call as a builtin so the inliner /
  optimizer **preserve it** (see the bug note below).
- `apps/bxdp/lsm.blood` — `file_open_scoped_ancestor`: denies when
  `current_ancestor_cgroup_id(AncestorLevel.get()) == TargetAncestorCgroup.get()`, two `ebpf.Global`s
  patched with `--global anc_level=<n> --global anc_cgid=<id>`.

### Verified on a real kernel

Gate 5 builds a two-level subtree `rung2b/` (level 1) ⊃ `rung2b/child/` (level 2), attaches
`ancestor.o` keyed on `anc_level=1, anc_cgid=<rung2b id>`, and checks a file open:

```
# gate 5 (rung 2, helper 2) - subtree deny: deny a target cgroup AND its descendants via ancestor id
target ancestor cgroup id (level 1): 52
outside subtree: open ALLOWED (ok)
inside descendant cgroup: open DENIED
RESULT: PASS rung1+2 (spine + scoped cgroup deny + subtree/ancestor deny)
```

The task in `rung2b/child` is denied even though its **own** cgroup id (72) ≠ the target (52): its
ancestor at level 1 **is** `rung2b` (52). That subtree match is what gate-4 exact-match cannot express.

### Bug the kernel gate caught (helper id 123, not 125)

The first subtree gate failed: every open was *allowed*, even for a task whose ancestor plainly
matched. Narrowing it down — the loader applied both `--global` overrides correctly, the relocations
and the compiled `call` were correct, the task was confirmed at cgroup level 2 — the helper simply
returned a nonzero value unrelated to any cgroup id and **independent of the level argument**, even
for out-of-range levels (which must return 0). A direct in-program `current_ancestor_cgroup_id(2) ==
current_cgroup_id()` comparison came out **false** for a level-2 task, which is impossible for a
correct helper. Root cause: `bpf_get_current_ancestor_cgroup_id` is helper **123**, not 125 — 125 is
a different helper entirely. Fixed by reading the id straight from the kernel UAPI
(`FN(get_current_ancestor_cgroup_id, 123, …)` in `linux/bpf.h`). Like the rung-1 `BPF_LSM_MAC` bug,
only a real `BPF_PROG_LOAD` + attach + run surfaced it.

## Rung 2 — what landed (LSM context-argument access)

The one variable: **reading the hook's context arguments**. Every rung so far reached kernel state
only through *helpers* (`current_cgroup_id`, `current_task`). But an LSM hook also receives its
subject as a *context argument* — for `lsm/file_open`, `ctx[0]` is the `struct file *` being opened.
Blood's BPF backend saved the context pointer into `r9` only for XDP/TC (packet reads); tracing/LSM
programs had **no way to reach their arguments**. This rung adds that, which is the prerequisite for
`bpf_d_path` (which needs `&file->f_path`).

- `compiler/asm/bpf/lower.blood` — the entry prologue now saves the context pointer (`r1`) into the
  callee-saved `r9` for **every** program type, not just packet hooks (`r1` is the context pointer at
  entry for all BPF program types, so the save is always valid and survives helper calls).
- `pkg/ebpf/packet.blood` — `ctx_arg0()` intrinsic: the hook's first argument (`ctx[0]`).
- `compiler/asm/bpf/lower.blood` — lowers `ebpf.ctx_arg0` to `ldxdw dst, [r9 + 0]` (forbidden in
  packet sections, where `r9` is the `xdp_md`/`__sk_buff` pointer, not an args array).
- `compiler/asm/bpf/inline.blood` + `opt.blood` — recognize `ctx_arg0` as a builtin so the inliner /
  optimizer preserve it (same preservation lesson as the ancestor helper).
- `apps/bxdp/lsm.blood` — `FileFlags` (`ebpf.CoreField` for `file.f_flags`) + `file_open_deny_write`:
  for tasks in the target cgroup, reads `ctx_arg0()` (the `struct file *`), CO-RE-reads `f_flags`,
  and denies (`-EPERM`) write-mode opens (`f_flags & O_ACCMODE`) while allowing read-only opens.

The cgroup check is the already-proven rung-2 harness, used only to keep the deny from bricking the
host (a *global* write-deny denies the attach driver's and shell's own write-opens — the kernel gate
caught exactly this). The **new** behaviour under test is purely the write-vs-read split, which is
keyed entirely on a value reached *through the context argument*: the gate fails closed unless both
`ctx_arg0` and a CO-RE field read off that argument work.

### Verified on a real kernel

Gate 6 attaches `writeflags.o` keyed on a fresh cgroup, confirms the host (root cgroup) stays
writable, then has a child join the cgroup and attempt a read-open and a write-open:

```
# gate 6 (ctx-arg rung) - in the target cgroup, deny WRITE-opens via ctx_arg0 + CO-RE f_flags read
write-deny target cgroup id: 92
sh: can't create /ctxprobe: Operation not permitted
inside cgroup: RALLOW WDENY
RESULT: PASS rung1+2+ctxarg (spine + scoped cgroup deny + subtree/ancestor deny + ctx-arg write-deny)
```

`RALLOW WDENY` = read-open allowed, write-open denied, for the same file in the same cgroup. The
only difference between the two is `f_flags`, read via `ctx_arg0 → struct file * → CO-RE f_flags` —
so the kernel accepted the ctx-arg load **and** returned a meaningful value from it. (Contrast gate 4,
which denies *all* opens in its cgroup: the gap between "all denied" and "only writes denied" is
exactly the ctx-arg contribution.) This is also the first LSM program to drive **CO-RE relocation
against vmlinux BTF** on the enforcement path, de-risking it ahead of `bpf_d_path`.

## Rung 2 — what landed (CO-RE field-address)

`bpf_d_path` needs `&file->f_path` — the *address* of a field, not its value. The `CoreField` derive
only ever read field *values* (`read`/`byte_size`/`exists`). This rung adds `{T}.addr(ctx)` = the
field's byte offset (CO-RE-relocated at load) **added to the base pointer**, so a program can form a
pointer into a kernel struct. It reuses the exact byte-offset relocation (`record_core` kind 0 +
`add64_imm`) the probe-read path already applies — just returns the relocated sum instead of feeding
it to `bpf_probe_read_kernel`.

The one variable vs the ctx-arg rung is **where the mode bits come from**. `file_open_deny_write_via_addr`
is a byte-for-byte twin of `file_open_deny_write`, except `flags` is `probe_read_u32(FileFlags.addr(file))`
(field address + explicit probe) instead of the fused `FileFlags.read(file)`. If the field-address
relocation is correct, the two programs must behave identically.

### Verified on a real kernel

Gate 7 attaches `writeaddr.o` on a fresh cgroup, confirms the host stays writable, then a child joins
and attempts a read-open and a write-open — and the verdict must equal gate 6's:

```
# gate 7 (field-address rung) - same write-deny, but flags read via &file->f_flags + probe_read
field-address target cgroup id: 112
inside cgroup: RALLOW WDENY
RESULT: PASS rung1+2+ctxarg+fieldaddr (spine + scoped cgroup deny + subtree/ancestor deny + ctx-arg write-deny + field-address write-deny)
```

`RALLOW WDENY`, identical to gate 6, and the gate also asserts `fieldaddr verdict == ctx-arg verdict`.
A wrong `&file->f_flags` offset would read the wrong bytes and the write-vs-read split would diverge —
so this is a teeth-having differential, not an "allow == pass" no-op. `addr` is now the primitive the
`bpf_d_path` rung builds `&file->f_path` from.

### Bug the kernel gate caught (global deny bricks the host)

The first cut made `file_open_deny_write` a *global* policy (no cgroup scope). Once attached it denied
**every** task's write-opens — including the gate's own `exec 6>/hold4` and `/dev/null` creation — so
the VM wedged before the test could run or detach (`can't create /dev/null: Operation not permitted`).
Same hazard as rung 1's deny-all, now for writes. Fixed by scoping the deny to the target cgroup. A
second, subtler artifact followed: the read probe used `2>/dev/null`, and opening `/dev/null` for
write is *itself* a write-open the policy correctly denied, corrupting the read result (`RDENY WDENY`)
— fixed in the gate, not the program. Both were only visible once a real `BPF_PROG_LOAD` + attach +
live opens ran.

## Rung 2 — what landed (`bpf_d_path`)

The one variable: the **`bpf_d_path` helper** (id `147`), which resolves a `struct path *` to its full
mount-root-relative pathname — the first policy keyed on the subject's **real resolved path**, the
foundation of path-based MAC. Getting `&file->f_path` reuses the already-proven CO-RE field *address*
(`addr`); the only genuinely new machinery is the helper call and its output buffer.

- `pkg/ebpf/isa.blood` — `Helper.DPath`, id `147` (read straight from the UAPI `FN(d_path, 147, …)`).
- `pkg/ebpf/packet.blood` — `d_path_len(path)` intrinsic: resolves `path` via `bpf_d_path` and returns
  the pathname length in bytes incl. the trailing NUL, or `0` on error.
- `compiler/asm/bpf/lower.blood` — reserves a 256-byte stack output buffer when a function uses
  `d_path_len`, and lowers the call to `bpf_d_path(path, &buf, 256)` with the negative-errno result
  clamped to `0`. `#147` is added to the centralized **tracing-only** and **GPL-only** helper gates
  (rejected in packet hooks and under a non-GPL license).
- `compiler/asm/bpf/inline.blood` + `opt.blood` — recognize `d_path_len` as a builtin so it is preserved.
- `pkg/ebpf/vm.blood` — `VmConfig.dpath` / `dpath_fault` + a dispatch arm for id `147` that writes the
  modeled pathname into the output buffer and returns its length, so the in-VM interpreter models it.
- `apps/bxdp/lsm.blood` — `FilePath` (a `CoreField` whose `addr` relocates to `&file->f_path`, projecting
  the first member `f_path.mnt` as a pointer so the CO-RE field-offset relocation matches vmlinux's
  `struct path`) + `file_open_deny_by_path`: for tasks in the target cgroup, resolves the opened file's
  real path and denies (`-EPERM`) opens whose pathname length ≥ `--global pathlen=<n>`.

The deny is keyed on the resolved-path **length** — the minimal property that still forces `bpf_d_path`
to actually run and resolve a real path. Byte-level path *matching* (a bounded loop the verifier must
accept) is rung 3; this rung lands the helper, its buffer, and the real-path decision. The path string
already lands in the reserved buffer inside the lowering — rung 3's matcher reads it.

### Verified on a real kernel

Gate 8 attaches `bypath.o` on a fresh cgroup with `pathlen=16`, confirms the host can still open a
long path (policy is cgroup-scoped), then a child joins and opens a short path and a long path:

```
# gate 8 (bpf_d_path rung) - deny opens whose REAL resolved path is >= a length threshold
d_path target cgroup id: 132
inside cgroup: SALLOW LDENY
RESULT: PASS rung1+2+ctxarg+fieldaddr+dpath (spine + scoped cgroup deny + subtree/ancestor deny + ctx-arg write-deny + field-address write-deny + real-path-length deny)
```

`SALLOW LDENY` = the short path (`/dp_s`, 6 bytes) is allowed and the long path (> 16 bytes) is denied,
for the same task in the same cgroup. The split is keyed entirely on the length `bpf_d_path(&file->f_path)`
returns — so the kernel accepted a `bpf_d_path` call on `lsm/file_open` (the `btf_allowlist_d_path`
question is answered **yes** by the verifier) and resolved a real path through the CO-RE field address.

## Rung 3a — what landed (`ebpf.ByteMap` + `PerCpuArray` + map-backed `bpf_d_path`)

Bee's path matcher operates on map-backed buffers and structs that cannot fit in the 512-byte BPF
stack (`PATHBUF: PerCpuArray<[u8; 4096]>`, `FS_DENY: HashMap<u64, DenyList>` at 1,160 bytes, and
`MATCH_STATE: PerCpuArray<[u16; 6]>`). Previously Blood's `KernelMap` only supported `u64` values
and had no `PerCpuArray` or map-value pointer access, while `d_path_len` hid the path bytes in a
256-byte stack scratch buffer.

This rung adds `ebpf.ByteMap` — a fixed-size byte-buffer / struct-valued map resource supporting
`array`, `percpu_array`, `hash`, and `lru_hash` with `value_bytes` in `1..=65535`:

- `pkg/ebpf/resources.blood` — `@derive(ebpf.ByteMap)` + `ebpf.byte_map_marker` generating
  `lookup(key) -> u64`, bounds-checked `load_u8/16/32/64(ptr, off)` and `store_u8/16/32/64(ptr, off, val)`,
  and `d_path(ptr, path) -> u64`.
- `compiler/asm/bpf/resources.blood` — lowers `lookup` to `bpf_map_lookup_elem` (claiming the
  `MapDef` with `PerCpuArray`/`Array`/`Hash`/`LruHash` and `value_bytes`), lowers `load_*`/`store_*`
  with inline null check + unsigned `Jge` bounds check before `ptr + off` `ldx`/`stx`, and lowers
  `d_path` to `bpf_d_path(path, ptr, value_bytes)` under the centralized tracing-only + GPL-only gate.
  No `inline.blood`/`opt.blood` edits needed (both recognize `bpf_resource` generically).
- `pkg/ebpf/vm.blood` — extends the `bpf_d_path` (#147) VM model to write into `VM_MAPVAL_BASE`
  map-value pointers as well as stack frames.
- `pkg/ebpf_linux/maps.blood` — enables `MapType.PerCpuArray` (with 4-byte `u32` key validation) in
  `validate_object`; `xdp.c` already forwards `map_type.id()` (`6`) and arbitrary `value_size` to
  `BPF_MAP_CREATE`.
- `apps/bxdp/lsm.blood` — `PathBuf` (4096-byte `PerCpuArray`, mirroring bee's `PATHBUF`) +
  `file_open_deny_by_path_byte`: resolves `&file->f_path` into `PathBuf`, reads `buf[0]` and `buf[1]`,
  roundtrips `buf[1]` through offset `4094` (`store_u16` + `load_u16`, well past the 512-byte stack
  limit), and denies opens matching `buf[0] == '/' && echoed == deny_ch`.

### Verified on a real kernel

Gate 9 attaches `bypathbyte.o` on a fresh cgroup with `--global deny_ch=122` (`'z'`) and probes two
files of the **exact same length** (`/a_bmap_probe` and `/z_bmap_probe`, both 13 bytes) so length
alone cannot distinguish them:

```
# gate 9 (rung 3a: PerCpuArray + ByteMap) - bpf_d_path into 4096B PATHBUF + byte-level deny
rung3a target cgroup id: 152
sh: can't open /z_bmap_probe: Operation not permitted
inside cgroup: AALLOW ZDENY
RESULT: PASS rung1+2+ctxarg+fieldaddr+dpath+bytemap (spine + scoped cgroup deny + subtree/ancestor deny + ctx-arg write-deny + field-address write-deny + real-path-length deny + 4096B PerCpuArray path-byte deny)
```

`AALLOW ZDENY` proves `BPF_MAP_TYPE_PERCPU_ARRAY` creation, `PTR_TO_MAP_VALUE` survival across Blood's
8-byte-aligned stack spills, `bpf_d_path` writing directly into a 4096-byte map value, and bounds-checked
byte reads + tail writes (`offset 4094`) all pass the Linux 6.18.71 verifier live.

## Rung 3b — what landed (full bee-parity bounded path matcher)

The crux of the hill-climb: porting all four of bee's verifier-safe bounded path matchers
(`match_subtree`, `match_postfix`, `match_segment`, `match_bounded_star`), `rule_matches`,
`fs_match_mode`, and the `file_open` policy evaluator (`file_open_match_fs`) — sharing the exact
1,160-byte `DenyList` wire layout (`bee_common::layout`) — with N/N corpus parity in the Blood eBPF
VM **and** passing Linux 6.18.71's 1,000,000-instruction BPF verifier budget live.

- `pkg/ebpf_linux/maps.blood` + `tracing.blood` — `Xdp.map_insert_raw` and `Tracing.map_insert_raw`
  for seeding pre-encoded `ByteMap` values larger than 512 bytes (the 1,160-byte `DenyList`).
- `apps/bxdp/lsm/matcher.blood` — shared wire constants, unified 24-byte CO-RE `struct file` layout
  (`FileMode` + `FilePathForMatch`), `FsDeny` (`hash`, 1,160B), `MatchState` (`percpu_array`, 16B),
  `WriteDefaultDeny` global, all four `@inline(never) @overflow(wrap)` matcher subprograms +
  `lsm_rule_matches` + `lsm_fs_match_mode` + `file_open_match_fs`, and userspace `--fs-rule`
  parser + specificity-sorted 1,160B `DenyList` encoder.
- `apps/bxdp/main.blood` + `trace_demo.blood` — repeatable `--fs-rule KIND:MODE:PATTERN` on
  `bxdp lsm-attach` seeding `fs_deny` for `--global cgid=<id>` before `prog.attach()`.
- `compiler/asm/bpf/{lower,opt,resources}.blood` — general BPF codegen optimizations that shrank
  `fsmatch.o` by 32% (`16,120 B → 10,976 B`) so the full 8-rule × 4-matcher program verifies cleanly
  under Linux's 1M-instruction limit:
  - Constant `.Cast` folding in `bpf_immediates` / `bpf_is_elided_op` (turns `u32 -> u64` shift
    counts into single-instruction immediate shifts) + scalar-arg constant forwarding for `ByteMap`.
  - Direct constant-offset `ByteMap` `load_*`/`store_*` (`ldx`/`stx [r1 + c]` instead of runtime
    `Jge` + `add64_reg`).
  - Intra-block copy propagation (`Pass 1.5` in `opt.blood`).
  - Read-only `u64` slot aliasing (`aliased_load`) + empty-`.Jump` trampoline block threading in
    `lower.blood`.
- `compiler/check/ebpf_tests.blood` — Rung 3b VM parity test verifying 60+ corpus cases mirrored
  from `bee/crates/common/src/matcher.rs` (all 4 rule kinds, trailing slashes, root `/`, segment
  boundaries & >192B fail-closed truncation, bounded-star backtracking & trailing `*`, specificity
  ordering, read/write/deny precedence, and `write_default_deny`).

### Verifier lessons caught by the real kernel gate

1. **Pre-loop `if` clamps double verification:** `let count = if raw_count < 8 { raw_count } else { 8 }`
   split `lsm_fs_match_mode` into two unprunable verifier states (`count = 8` vs `count = 0..7`),
   doubling the entire 8-rule × 4-matcher verification from ~500k to >1M insns. Using
   `let count = FsDeny.load_u32(list, 0)` directly (bounded by `while i < 8`) eliminates the fork.
2. **Static OOB pruning on `rule_off`:** clamping `local_rule_off <= 1016` (`8 + 7 * 144`) in
   `lsm_rule_matches` makes every `bytes_off + (0..127)` provably `<= 1159 < 1160`, statically
   pruning every OOB branch inside `FsDeny.load_*` to zero verifier forks.
3. **Pack loop-carried state in map memory:** keeping `(bi, pi, star_pi, star_bi)` packed in one
   `u64` (`MatchState[0]`) and `(comp_pos, rlen)` in one `u32` prevents per-iteration scalar
   narrowing and cuts loop body size so every matcher converges linearly.
4. **Unified CO-RE struct layouts:** all `@ebpf.CoreField(name: "file", ...)` projections in one
   program must share the same local struct byte size so `BpfResources.record_core` merges them into
   one local BTF `struct file`.

### Verified on a real kernel

Gate 10 attaches `fsmatch.o` on a fresh cgroup with `--global write_default_deny=1` and a 6-rule
policy spanning all four rule kinds + specificity ordering (`subtree:write:/m_work`,
`subtree:read:/m_work/ro`, `subtree:deny:/m_work/secret`, `postfix:deny:.key`,
`segment:deny:vault`, `star:deny:tok_*.txt`), then probes 10 live file opens:

```
# gate 10 (rung 3b: full bee-parity bounded path matcher) - all 4 rule kinds + specificity + write-default-deny
rung3b target cgroup id: 172
sh: can't create /m_work/ro/file.txt: Permission denied
sh: can't open /m_work/secret/id: Permission denied
sh: can't open /m_work/app.key: Permission denied
sh: can't open /m_work/vault/data: Permission denied
sh: can't open /m_work/tok_prod.txt: Permission denied
sh: can't create /m_unlisted: Permission denied
inside cgroup: WOK RRO WRODENY SECDENY KEYDENY VLTDENY VLTSOK TOKDENY ULR ULWDENY
RESULT: PASS rung1+2+3 (spine + cgroup + ctxarg + fieldaddr + dpath + bytemap + full bee-parity bounded path matcher)
```

All 10 verdicts match bee's policy semantics on Linux 6.18.71 (`-EACCES` / `Permission denied` on
every deny, allow on every permitted read/write and on `/m_work/vaults/data` segment-boundary check).

## Rung 4a — what landed (`lsm/socket_connect`)

The first non-`file_open` LSM hook: egress IPv4/IPv6 allowlist enforcement mirroring bee's
`socket_connect` + `parse_ip_sockaddr` + `mediate_sockaddr` + 32-byte `NetKey` layout.

- `pkg/ebpf/packet.blood` + `compiler/asm/bpf/{lower,inline,opt}.blood` — multi-argument tracing/LSM
  context intrinsics `ctx_arg1()`..`ctx_arg4()` (`ldxdw dst, [r9 + n*8]`, forbidden in packet
  sections, preserved by the inliner/optimizer).
- `apps/bxdp/lsm/net.blood` — 32-byte zero-padding `@repr(C)` `NetKey` (exact mirror of
  `bee_common::layout::NetKey`), `NetAllow` (`hash` `ByteMap`, 4096 entries, 1B value),
  `socket_connect_filter` (`lsm/socket_connect`, 1,816 bytes / 227 BPF insns), userspace
  `--net-allow IP:PORT` / `[IPV6]:PORT` encoder, and `bxdp connect-probe` distinguishing `EPERM`
  (LSM deny) from `Ok` / `ECONNREFUSED` / `ENOENT` (LSM allow).
- `apps/bxdp/{main,trace_demo}.blood` — repeatable `--net-allow` seeding `net_allow` on
  `bxdp lsm-attach` and `bxdp connect-probe TARGET`.
- `compiler/check/ebpf_tests.blood` — 9-case VM parity test covering IPv4 allow/wrong-port/wrong-IP,
  short/null `sockaddr`, IPv6 allow/wrong-port, non-IP `AF_UNIX` fail-closed, and cgroup scoping.

### Verified on a real kernel

Gate 11 brings up `lo`, attaches `sockconn.o` (`bpf_lsm_socket_connect`) on a fresh cgroup seeded
with `--net-allow 127.0.0.1:18080 --net-allow '[::1]:18080'`, verifies host `connect()` stays
unaffected, and probes 6 live `connect()` calls inside the target cgroup:

```
# gate 11 (rung 4a: lsm/socket_connect) - IPv4/IPv6 NetAllow egress filter via ctx_arg1/ctx_arg2
rung4a target cgroup id: 192
inside cgroup: V4OK=ALLOW V4P=DENY V4A=DENY V6OK=ALLOW V6P=DENY UX=DENY
RESULT: PASS rung1+2+3+4a (spine + cgroup + ctxarg + fieldaddr + dpath + bytemap + bounded path matcher + socket_connect)
```

All 6 verdicts match bee's `socket_connect` semantics on Linux 6.18.71 (`EPERM` on unallowed IPv4
port/IP, unallowed IPv6 port, and non-IP `AF_UNIX`; allowed through LSM on seeded IPv4/IPv6).

## Rung 4b — what landed (`lsm/bprm_check_security`)

Executable allowlisting with `(i_ino, s_dev)` inode+device pinning and `bpf_d_path` subtree
matching — exact mirror of bee's `bprm_check_security` + `file_identity` + `allow_pins` +
`matches_any`, landed with **zero compiler changes** and **real CO-RE BTF relocations** (no
hardcoded per-kernel struct offsets):

- `apps/bxdp/lsm/exec.blood`:
  - Direct BTF CO-RE load `BinprmFile` (`linux_binprm.file`, `pointer: true`, `probe: false`) so the
    BPF verifier preserves `PTR_TO_BTF_ID_OR_NULL` (`struct file *`) and accepts `&file->f_path` as
    a trusted `struct path *` in `bpf_d_path`.
  - Unified 24B `struct file` CO-RE projections (`FileExecInode` + `FileExecPath`), unified 16B
    `struct inode` projections (`InodeIno` + `InodeSb`), and `SuperBlockDev` (`super_block.s_dev`)
    for the 3-hop pointer chase `bprm -> file -> f_inode -> {i_ino, i_sb -> s_dev}`.
  - `ExecAllow` (1160B `DenyList` hash `ByteMap`), `exec_allow_pins`, `exec_match_subtree`,
    `exec_matches_any`, and `bprm_check_security_filter` (4,040 B, `.BTF` + `.BTF.ext`).
  - Userspace `--exec-allow /prefix` and `--exec-allow pin:/path` (or `!/path`) with Linux glibc
    `st_dev` → kernel `s_dev` (`(major << 20) | minor`) conversion (`linux_kernel_dev`).
- `apps/bxdp/{main,trace_demo}.blood` — repeatable `--exec-allow` seeding `exec_allow` on
  `bxdp lsm-attach`.
- `compiler/check/ebpf_tests.blood` — shifted-BTF CO-RE VM parity test exercising all 4 kernel
  structs (`linux_binprm`, `file`, `inode`, `super_block`), path allow, unlisted deny, hardlink
  pin allow, wrong-device deny, and swapped-inode-at-pinned-path deny.

### Verified on a real kernel

Gate 12 attaches `bprm.o` (`bpf_lsm_bprm_check_security`) on a fresh cgroup with
`--exec-allow /ex_allow --exec-allow pin:/ex_pin/true`, verifies host exec stays unaffected, tests
path allow, unlisted deny, pinned allow, hardlink-at-unallowed-path allow, and then swaps
`/ex_pin/true` with a different inode at the exact same path to verify the pinned rule denies it:

```
# gate 12 (rung 4b: lsm/bprm_check_security) - CO-RE inode+dev pin + bpf_d_path exec allowlist
rung4b target cgroup id: 212
inside cgroup: PATH=ALLOW OTHER=DENY PIN=ALLOW HLINK=ALLOW SWAP=DENY
RESULT: PASS rung1+2+3+4ab (spine + cgroup + ctxarg + fieldaddr + dpath + bytemap + bounded path matcher + socket_connect + bprm_check_security)
```

`HLINK=ALLOW` proves `(i_ino, s_dev)` pin matching works through the 3-hop CO-RE chain regardless
of path; `SWAP=DENY` proves pinned rules (`ino != 0`) never fall back to path matching.

## Rung 4c — what landed (`bpf_probe_read_kernel_str` #115 + `lsm/path_unlink`)

Completes the final Rung 2 helper (`bpf_probe_read_kernel_str`, id `115`) and lands the first
`path_*` mutation hook (`lsm/path_unlink`), reusing Rung 3b's full bounded path matcher
(`lsm_fs_match_mode`) as a write operation:

- `pkg/ebpf/isa.blood` — `Helper.ProbeReadKernelStr` (id `115`, confirmed from UAPI).
- `pkg/ebpf/vm.blood` — VM model for helper `#115` supporting both stack and map-value buffers.
- `pkg/ebpf/resources.blood` + `compiler/asm/bpf/resources.blood` — `ByteMap.probe_read_str_at(ptr, off, src)`
  lowers to a single inline null-checked + unsigned `Jge` bounds-checked `bpf_probe_read_kernel_str(ptr + off, min(256, value_bytes), src)`
  under the centralized tracing-only + GPL-only gate (writes `dentry->d_name.name` directly into
  `PATHBUF + pos` with a constant size `256`, avoiding a separate `NAMEBUF` copy).
- `apps/bxdp/lsm/path.blood` — CO-RE `DentryNamePtr` (`dentry.d_name.name`, `pointer: true, probe: true`),
  `@inline(never)` `lsm_append_dentry_name` (keeps the `dir == "/"` branch single-state before
  `lsm_fs_match_mode`), and `path_unlink_match_fs` (11,936 B, `.BTF` + `.BTF.ext`).
- `compiler/check/ebpf_tests.blood` — shifted-BTF CO-RE VM parity test (`23/23` pass) covering
  `probe_read_str_at`, nested `dentry.d_name.name` relocation, write allow, read-only deny, and
  root `"/"` single-slash assembly.

### Verified on a real kernel

Gate 13 attaches `pathunlink.o` (`bpf_lsm_path_unlink`) on a fresh cgroup with
`--global write_default_deny=1` and a 5-rule policy spanning subtree write/read, postfix deny,
bounded-star deny, and a root-directory file (`/u_root_del`), then tests 6 live `rm` unlinks:

```
# gate 13 (rung 4c: lsm/path_unlink) - dir bpf_d_path + dentry->d_name.name probe_read_kernel_str + bounded matcher
rung4c target cgroup id: 232
inside cgroup: WOK=ALLOW RO=DENY KEEP=DENY STAR=DENY ROOTOK=ALLOW ROOTDENY=DENY
RESULT: PASS rung1+2+3+4abc (spine + cgroup + ctxarg + fieldaddr + dpath + bytemap + bounded path matcher + socket_connect + bprm_check_security + path_unlink)
```

`ROOTOK=ALLOW ROOTDENY=DENY` proves `dir == "/"` assembles `"/u_root_del"` without doubling the
leading slash; `RO=DENY KEEP=DENY STAR=DENY` prove full Rung 3b matcher reuse under `lsm/path_unlink`.

## Rung 4d — what landed (`lsm/path_mkdir`, `lsm/path_chmod`, dual-endpoint `lsm/path_rename` + BPF Global Subprograms)

Completes Rung 4's `path_*` mutation suite (`path_mkdir` reusing `path_unlink_match_fs`,
`path_chmod` via single-path `path_only_match_fs`, and dual-endpoint `path_rename` mediating BOTH
`old_dir+old_dentry` and `new_dir+new_dentry` via `ctx_arg0..3`).

Calling the full 8-rule × 4-matcher engine twice in one program (`path_rename`) initially exceeded
Linux's 1,000,000-instruction verifier budget (~1.35M insns). Rather than weakening the matcher, we
landed **Linux BPF Global Subprograms** (`BPF_BTF_LOAD` + `prog_btf_fd` + `BTF_FUNC_GLOBAL` +
`.BTF.ext` `func_info`) so Linux verifies scalar-arg global subprograms **once** independently of
callers:

- `pkg/ebpf/btf.blood` — `BTF_FUNC_STATIC`/`GLOBAL`/`EXTERN`, `BtfBuilder.add_func_proto` +
  `add_func` + public `intern_int`, `BtfFuncInfo`, `parse_btf_ext_func_info` (converting `.BTF.ext`
  byte offsets to `BPF_PROG_LOAD` instruction indices), and `encode_btf_func_info`.
- `pkg/ebpf/elf.blood` — preserves `.BTF.ext` bytes on `ebpf.Object.btf_ext` across CO-RE loading.
- `pkg/ebpf/packet.blood` — zero-instruction `ebpf.global_subprog()` intrinsic marking an
  `@inline(never)` scalar-arg BPF subprogram as `BTF_FUNC_GLOBAL` (`vlen = 1`).
- `compiler/asm/bpf/{inline,lower,resources}.blood` — emits `BTF_KIND_FUNC_PROTO` + `BTF_KIND_FUNC`
  and `.BTF.ext` `func_info` alongside CO-RE relocations whenever a lowered program contains a global
  subprogram; also adds intra-block `LoadPlace` slot aliasing, `unused_reg` dead `ByteMap.store_*`
  return elision, and direct immediate `st_imm` stores.
- `pkg/ebpf_linux/{xdp.c,xdp.blood,maps.blood}` — `blood_xdp_load_prog_btf` calls `BPF_BTF_LOAD`,
  attaches `prog_btf_fd` + `func_info` (`func_info_rec_size = 8`) to `BPF_PROG_LOAD`, and closes the
  temporary BTF fd cleanly.
- `apps/bxdp/lsm/path.blood` — marks `lsm_mediate_pathbuf_write(cgid: u64, plen: u64) -> i32` with
  `ebpf.global_subprog()`, adds `path_only_match_fs` (`lsm/path_chmod` / `path_truncate` /
  `path_chown`) and `path_rename_match_fs` (`lsm/path_rename` via `ctx_arg0..3`), and clamps the
  caller return (`if lsm_mediate_pathbuf_write(...) != 0i32 { -13i32 } else { 0i32 }`) so Linux sees
  a bounded `[-4095, 0]` LSM return code after the global call returns an unknown scalar `R0`.
- `pkg/ebpf/ebpf_tests.blood` (`72/72`), `pkg/ebpf_linux/` (`16/16`), and
  `compiler/check/ebpf_tests.blood` (`24/24`) — verify `BTF_FUNC_GLOBAL` + `.BTF.ext` `func_info`
  coexistence with CO-RE and dual-endpoint `path_rename` VM parity.

### Verified on a real kernel

Gates 14 & 15 run on Linux 6.18.71 (`bpf-lsm: active`):
- Gate 14 attaches `pathmkdir.o` (`lsm/path_mkdir`) and `pathchmod.o` (`lsm/path_chmod`) on fresh
  cgroups with `write_default_deny=1`, testing `mkdir` and `chmod` across writable, read-only, and
  postfix-denied paths.
- Gate 15 attaches `pathrename.o` (`lsm/path_rename`), verifying `Func#2 ('bxdp_bxdp_lsm_mediate_pathbuf_write')`
  as a global subprogram and testing all 4 rename directions (`writable→writable`, `ro→writable`,
  `writable→ro`, `writable→.keep`):

```
# gate 14 (rung 4d: lsm/path_mkdir + lsm/path_chmod) - dir+dentry reuse and path-only write hooks
inside cgroup: MKOK=ALLOW MKRO=DENY CHOK=ALLOW CHRO=DENY CHKEEP=DENY
# gate 15 (rung 4d: lsm/path_rename) - dual-endpoint ctx_arg0..3 write mediation
inside cgroup: WW=ALLOW ROW=DENY WRO=DENY WKEEP=DENY
RESULT: PASS rung1+2+3+4 (spine + cgroup + ctxarg + fieldaddr + dpath + bytemap + bounded path matcher + socket_connect + bprm_check_security + path_unlink/mkdir/chmod/rename)
```

All 15/15 kernel gates pass on Linux 6.18.71.

## Rung 5a — what landed (`ScopeMeta` observe/enforce + ancestor `resolve_scope` + 304B `AuditRecord` `RingBuf`)

Adds bee's multi-scope policy metadata (`ScopeMeta`: 8 bytes in `scopes`, supporting simultaneous
`enforce` and `observe` shadow modes plus ancestor cgroup resolution) and bee's exact 304-byte
`AuditRecord` wire format emitted over `BPF_MAP_TYPE_RINGBUF` (`audit_rb`, 256 KiB) with zero BPF
stack usage:

- `pkg/ebpf/resources.blood` + `compiler/asm/bpf/resources.blood` — `@derive(ebpf.ByteRing)`
  generating `{T}.output(ptr: u64)` lowered to null-checked `bpf_ringbuf_output(map_fd, ptr, record_bytes, 0)`
  directly from a `PerCpuArray` `ByteMap` pointer (zero stack bytes used, works in both Linux and
  Blood's eBPF VM).
- `pkg/ebpf/loader.blood` + `pkg/ebpf_linux/{maps,tracing}.blood` — `Ebpf.ringbuf_poll_raw_vm`,
  `Xdp.ringbuf_drain_raw`, and `Tracing.ringbuf_drain_raw` for draining fixed-width raw records
  (such as 304-byte `AuditRecord`s) from the mmapped ring buffer.
- `apps/bxdp/lsm/audit.blood`:
  - `Scopes` (`scopes` hash map, 8B `ScopeMeta` = `{ mode, flags, _pad[6] }`), `AuditBuf`
    (`audit_buf` percpu_array, 304B), and `AuditRing` (`audit_rb` ringbuf, 256 KiB, 304B records).
  - Global subprograms (`ebpf.global_subprog()`): `lsm_resolve_scope` (direct + 16-level ancestor
    walk), `lsm_executor_cgroup_id` (immediate child under policy scope), `lsm_emit_audit` (assembles
    exact 304B `bee::AuditRecord` with `ts_ns`, `cgroup_id`, `executor_cgroup_id`, `pid`, `tgid`,
    `op`, `decision`, `access`, `errno`, `target_len`, and up to 255B resolved path from `PathBuf`),
    `lsm_fs_match_mode_cgid` (isolates the 8-rule matcher from `observe`/`wdd`/`is_write` states),
    and `lsm_mediate_file_open_audit`.
  - `file_open_audit` (`fsaudit.o`, 16 KiB) + userspace `--scope CGID:MODE[:FLAGS]`,
    `--scope-rule CGID:KIND:MODE:PATTERN`, and `--drain-audit` CLI flags in `apps/bxdp/{main,trace_demo}.blood`.
- `compiler/check/ebpf_tests.blood` (`25/25`) — VM parity test verifying simultaneous `enforce`,
  descendant ancestor-walk `enforce`, `observe` shadow mode, and exact 304-byte `AuditRecord`
  decoding.

### Verified on a real kernel

Gate 16 attaches one `fsaudit.o` (`lsm/file_open`) simultaneously managing an `enforce` scope
(`rung5a_enf`), its descendant `child` cgroup (`rung5a_enf/child`), and an `observe` shadow scope
(`rung5a_obs`), verifies unmanaged host opens stay unaffected with zero audit records, probes reads
and writes in all three cgroups, and drains live 304-byte records from `audit_rb`:

```
# gate 16 (rung 5a: ScopeMeta enforce+observe + ancestor resolve_scope + 304B AuditRecord RingBuf)
rung5a scopes: enforce=292 child=312 observe=332
inside cgroups: EOK=ALLOW ESECD=DENY ECHW=DENY OSEC=ALLOW OW=ALLOW
AUDIT op=file_open decision=denied access=read errno=-13 cgid=292 exec_cgid=292 pid=235 tgid=235 ts_ok=1 target=/a_work/secret/key
AUDIT op=file_open decision=denied access=write errno=-13 cgid=292 exec_cgid=312 pid=236 tgid=236 ts_ok=1 target=/a_unlisted_enf
AUDIT op=file_open decision=observed access=read errno=0 cgid=332 exec_cgid=332 pid=237 tgid=237 ts_ok=1 target=/a_work/secret/key
AUDIT op=file_open decision=observed access=write errno=0 cgid=332 exec_cgid=332 pid=237 tgid=237 ts_ok=1 target=/a_unlisted_obs
RESULT: PASS rung1+2+3+4+5a
```

All 16/16 kernel gates pass on Linux 6.18.71.

## Rung 5b — what landed (multi-hook unified LSM ELF `bee_lsm.o`)

Brings Blood's eBPF stack to full architectural parity with `bee-ebpf`: ONE `.bpf.o` object
(`bee_lsm.o`) containing all 7 core `lsm/*` hooks (`lsm/file_open`, `lsm/socket_connect`,
`lsm/bprm_check_security`, `lsm/path_unlink`, `lsm/path_mkdir`, `lsm/path_chmod`, `lsm/path_rename`)
sharing ONE set of 8 kernel maps (`scopes`, `fs_deny`, `net_allow`, `exec_allow`, `pathbuf`,
`match_state`, `audit_buf`, `audit_rb`), compiled, CO-RE-relocated, loaded, and attached in a
single invocation:

- `compiler/drive/{cli_parse,build/bpf}.blood` — `--bpf-section "SEC1=FN1,SEC2=FN2,..."` lowers
  multiple named functions reachable from an anchor entry into one multi-section ELF sharing maps,
  globals, `.BTF`, and per-section `.BTF.ext` (`func_info` + CO-RE relocations).
- `compiler/asm/bpf/resources.blood` — globally deduplicates `BTF_KIND_FUNC` names across sections
  inside `.BTF`.
- `pkg/ebpf/loader.blood` + `pkg/ebpf_linux/{maps,tracing}.blood` — `Loader.specialize_all`,
  `validate_multi_tracing_object`, and `TracingGroup` (`load_tracing_multi`, `load_lsm_multi_elf`,
  `attach_all`, `detach_all`, `map_insert_raw`, `ringbuf_drain_raw`), reading `/sys/kernel/btf/vmlinux`
  once, creating shared maps once, and loading/attaching every hook with its own `attach_btf_id`
  and section `func_info`.
- `apps/bxdp/lsm/bundle.blood` — unified non-overlapping 32-byte local `struct file` CO-RE layout
  (`BundleFileMode`, `BundleFilePath`, `BundleFileInode` with strictly ascending `bits_offset`
  `0, 64, 192` so Linux `BPF_BTF_LOAD` accepts the merged struct), global audit helpers
  (`lsm_emit_audit_net`, `lsm_mediate_pathbuf_write_audit`, `lsm_mediate_exec_audit`,
  `lsm_mediate_net_audit`), all 7 `bundle_*` hooks + `lsm_bundle_anchor`, and `--scope-net` /
  `--scope-exec` CLI flags in `apps/bxdp/{main,trace_demo,lsm_audit}.blood`.
- `pkg/ebpf_linux/tracing_tests.blood` (`17/17`) and `compiler/check/ebpf_tests.blood` (`26/26`) —
  multi-hook ELF lowering, shared-map specialization, and independent `.BTF.ext` `func_info` tests.

### Verified on a real kernel

Gate 17 loads and attaches ONE `bee_lsm.o` (`attached 7 hooks (lsm/file_open..)`) managing an
`enforce` scope and an `observe` shadow scope simultaneously, exercises all 7 hooks live on Linux
6.18.71, and drains 9 live 304-byte `AuditRecord`s from the single shared `audit_rb` ring buffer:

```
# gate 17 (rung 5b: unified 7-hook bee_lsm.o) - ONE ELF sharing maps + audit_rb across all 7 LSM hooks
rung5b unified scopes: enforce=352 observe=372
unified 7-hook verdicts: OPEN=DENY NETOK=ALLOW NETNO=DENY EXOK=ALLOW EXNO=DENY UNL=DENY MK=DENY CH=DENY RN=DENY ONET=ALLOW OEX=ALLOW
AUDIT op=file_open decision=denied access=write errno=-13 cgid=352 exec_cgid=352 pid=266 tgid=266 ts_ok=1 target=/b_unlisted_f
AUDIT op=connect decision=denied access=unknown errno=-1 cgid=352 exec_cgid=352 pid=268 tgid=268 ts_ok=1 target=127.0.0.1:18081
AUDIT op=exec decision=denied access=unknown errno=-13 cgid=352 exec_cgid=352 pid=270 tgid=270 ts_ok=1 target=/b_ex_no/true
AUDIT op=path_unlink decision=denied access=write errno=-13 cgid=352 exec_cgid=352 pid=271 tgid=271 ts_ok=1 target=/b_work/ro/stay
AUDIT op=path_mkdir decision=denied access=write errno=-13 cgid=352 exec_cgid=352 pid=272 tgid=272 ts_ok=1 target=/b_work/ro/sub
AUDIT op=path_chmod decision=denied access=write errno=-13 cgid=352 exec_cgid=352 pid=273 tgid=273 ts_ok=1 target=/b_work/ro/stay
AUDIT op=path_rename decision=denied access=write errno=-13 cgid=352 exec_cgid=352 pid=274 tgid=274 ts_ok=1 target=/b_work/ro/mv_b
AUDIT op=connect decision=observed access=unknown errno=0 cgid=372 exec_cgid=372 pid=276 tgid=276 ts_ok=1 target=127.0.0.1:18081
AUDIT op=exec decision=observed access=unknown errno=0 cgid=372 exec_cgid=372 pid=277 tgid=277 ts_ok=1 target=/b_ex_no/true
RESULT: PASS rung1+2+3+4+5
```

All 17/17 kernel gates pass on Linux 6.18.71.

## Rung 5c — what landed (Live stacked shadow-mode differential vs Rust `bee-lsm` + `bee_common`)

Gate 18 in `apps/bxdp/conformance/lsm/run-local-vm.sh` executes the live shadow-mode promotion
protocol on Linux 6.18.71 across three independent layers, proving **zero divergence**:

1. **Stacked 7-hook shadow mode (Blood `enforce` + Blood `observe` on the same cgroup):** attaches
   `bee_lsm.o` in `enforce` mode first and a second `bee_lsm.o` instance in `observe` mode second.
   Because Linux's `bpf_trampoline_link_prog` inserts hooks LIFO (`hlist_add_head`), attaching the
   shadow candidate *after* the running authority places `observe` at the head: it inspects every
   syscall first, emits a 304-byte `Observed` `AuditRecord`, returns `0`, and passes control to the
   existing `enforce` authority. Draining both ring buffers and running `diff -u` on normalized
   `(op, access, cgid, exec_cgid, pid, tgid, ts_ok, target)` produces **12/12 identical events,
   ZERO divergence**.
2. **Real Rust `bee_common::matcher::fs_open_blocked` oracle vs live Linux 6.18.71 enforcement:**
   when `BEE_SHADOW_ORACLE` (compiled from `bee/crates/common`) and `BEE_RUST_LSM` (the unmodified
   Rust `bee-lsm` ELF) are supplied, evaluates the 10-case multi-rule filesystem matrix (`subtree`,
   `postfix`, `segment`, `bounded-star`, specificity, `write_default_deny`) through Rust's real
   `bee_common::matcher` and asserts exact equality with Blood's live kernel verdicts (**10/10
   identical**).
3. **Live stacked kernel shadow mode vs unmodified Rust `bee-lsm` (`lsm/socket_connect`):**
   attaches unmodified Rust `bee-lsm` (`enforce`, via `aya 0.14`) first and Blood's `bee_lsm.o`
   (`observe`) second on the **exact same cgroup** (`412`) on Linux 6.18.71, runs 6 live IPv4/IPv6/Unix
   `connect()` probes, drains BOTH 304-byte ring buffers (`Blood audit_rb` vs `Rust AUDIT_RB`), and
   diffs them field-for-field:

```
stacked 7-hook shadow diff: ZERO DIVERGENCE (12/12 identical events)
rust bee_common oracle FS verdicts: ALLOW ALLOW DENY DENY DENY DENY ALLOW DENY ALLOW DENY
blood live 6.18.71 FS verdicts:     ALLOW ALLOW DENY DENY DENY DENY ALLOW DENY ALLOW DENY
live Rust-enforced + Blood-shadowed connect verdicts: V4OK=ALLOW V4P=DENY V4A=DENY V6OK=ALLOW V6P=DENY UX=DENY
--- Blood observe 304B audit_rb ---
AUDIT op=connect decision=observed access=unknown errno=0 cgid=412 exec_cgid=412 pid=358 tgid=358 ts_ok=1 target=127.0.0.1:18081
AUDIT op=connect decision=observed access=unknown errno=0 cgid=412 exec_cgid=412 pid=359 tgid=359 ts_ok=1 target=127.0.0.2:18080
AUDIT op=connect decision=observed access=unknown errno=0 cgid=412 exec_cgid=412 pid=361 tgid=361 ts_ok=1 target=ipv6:18081
AUDIT op=connect decision=observed access=unknown errno=0 cgid=412 exec_cgid=412 pid=362 tgid=362 ts_ok=1 target=non_ip
--- Rust bee-lsm enforce 304B AUDIT_RB ---
AUDIT op=connect decision=denied access=unknown errno=-1 cgid=412 exec_cgid=412 pid=358 tgid=358 ts_ok=1 target=127.0.0.1:18081
AUDIT op=connect decision=denied access=unknown errno=-1 cgid=412 exec_cgid=412 pid=359 tgid=359 ts_ok=1 target=127.0.0.2:18080
AUDIT op=connect decision=denied access=unknown errno=-1 cgid=412 exec_cgid=412 pid=361 tgid=361 ts_ok=1 target=ipv6:18081
AUDIT op=connect decision=denied access=unknown errno=-1 cgid=412 exec_cgid=412 pid=362 tgid=362 ts_ok=1 target=non_ip
LIVE SHADOW DIFF (Blood bee_lsm.o observe vs Rust bee-lsm enforce): ZERO DIVERGENCE (4/4 304B AuditRecords match field-for-field including PID/TGID/target!)
RESULT: PASS rung1+2+3+4+5+shadow
```

### Empirical CO-RE portability finding vs hardcoded Rust offsets

Probing Linux 6.18.71's `/sys/kernel/btf/vmlinux` confirms why `bee-lsm`'s FS/exec hooks cannot
pass its own `kbtf.rs` startup guard on Linux 6.18.71 (or host Linux 7.3) without retargeting and
recompiling with nightly Rust + `bpf-linker`, whereas Blood's single `bee_lsm.o` runs unmodified
across all three kernels via real CO-RE BTF relocations:

| Field | `bee-lsm` hardcoded (6.8) | Linux 6.18.71 | Host Linux 7.3 | Blood `bee_lsm.o` (CO-RE) |
|---|---|---|---|---|
| `file.f_mode` | `20` | `4` | `4` | relocated at load |
| `file.f_inode` | `168` | `32` | `32` | relocated at load |
| `inode.i_ino` | `80` | `64` | `64` | relocated at load |
| `inode.i_sb` | `56` | `40` | `40` | relocated at load |
| `linux_binprm.file` | `64` | `64` | `88` | relocated at load |

All 18/18 kernel gates pass on Linux 6.18.71.

## Rung 6 — what landed (Full 15/15 `bee-lsm` hook parity + exfiltration taint correlation)

Expands the single unified ELF `bee_lsm.o` (197 KiB) from 7 hooks to **all 15/15 LSM hooks** in
`bee/crates/userspace/src/loader.rs::HOOKS` sharing **11 kernel maps** (`scopes`, `fs_deny`,
`net_allow`, `exec_allow`, `exfil_sensitive`, `exfil_taint`, `pathbuf`, `walkbuf`, `match_state`,
`audit_buf`, `audit_rb`) plus scope-wide exfiltration taint correlation:

- **All 15 hooks in ONE `bee_lsm.o`:**
  1. `lsm/file_open` (`OP_FILE_OPEN = 0` + sensitive-open exfil taint latching)
  2. `lsm/socket_connect` (`OP_CONNECT = 2` + `OP_EXFIL = 3`)
  3. `lsm/socket_sendmsg` (`OP_SENDMSG = 4` + `OP_EXFIL = 3`, CO-RE `msghdr.{msg_name, msg_namelen}`)
  4. `lsm/bprm_check_security` (`OP_EXEC = 1`)
  5. `lsm/path_unlink` (`OP_PATH_UNLINK = 5`)
  6. `lsm/path_rmdir` (`OP_PATH_RMDIR = 6`)
  7. `lsm/path_mkdir` (`OP_PATH_MKDIR = 7`)
  8. `lsm/path_mknod` (`OP_PATH_MKNOD = 8`, bounded 16-depth `dentry->d_parent` walk)
  9. `lsm/path_symlink` (`OP_PATH_SYMLINK = 9`)
  10. `lsm/path_truncate` (`OP_PATH_TRUNCATE = 10`)
  11. `lsm/file_truncate` (`OP_FILE_TRUNCATE = 11`, CO-RE `file.f_path.dentry` + bounded `dentry->d_parent` walk)
  12. `lsm/path_chmod` (`OP_PATH_CHMOD = 12`)
  13. `lsm/path_chown` (`OP_PATH_CHOWN = 13`)
  14. `lsm/path_rename` (`OP_PATH_RENAME = 14`, dual endpoint)
  15. `lsm/path_link` (`OP_PATH_LINK = 15`, dual endpoint: destination `new_dir+new_dentry` + source `old_dentry->d_parent` walk)
- **8× verifier speedup via single-rule global subprograms:** lifting the single-rule 4-kind matcher
  into `lsm_fs_rule_matches_cgid` (`apps/bxdp/lsm/audit.blood`) and `lsm_exfil_rule_matches_cgid`
  (`apps/bxdp/lsm/bundle.blood`) makes Linux verify the 4-kind matcher **once** per map (~65k insns
  instead of 8 × 65k ≈ 520k), allowing `lsm/file_open` to run both `FsDeny` and `ExfilSensitive`
  matching well within the 1M-instruction verifier budget and speeding up verification of all 11
  FS/path hooks.
- **Bounded `dentry->d_parent` walk for hooks outside `btf_allowlist_d_path`:** `lsm_walk_dentry_to_pathbuf`
  plus global copy subprograms `lsm_copy_comp_to_walk` and `lsm_copy_walk_to_path` over `WalkBuf`
  (4096B `PerCpuArray`) resolve paths safely for `path_mknod`, `file_truncate`, and `path_link`
  source hardlink-escape detection without `bpf_d_path`.
- **Exfiltration correlation (`FLAG_EXFIL_ENFORCED = 4`):** `ExfilSensitive` (`exfil_sensitive`
  1160B hash `ByteMap`), `ExfilTaint` (`exfil_taint` `u64 -> u64` `KernelMap`), `lsm_check_exfil_taint`,
  and `--scope-exfil CGID:KIND:MODE:PATTERN`. Once any task in a scope opens a sensitive file,
  `exfil_taint[cgid] = 1` latches and blocks **even allowlisted** `connect()` and `sendto()`/`sendmsg()`
  calls with `-EPERM` and `OP_EXFIL` (`op=exfil`) 304B `AuditRecord`s.
- **Userspace probes & VM parity test:** added `bxdp sendto-probe`, `bxdp ftruncate-probe` (path or
  inherited `fd:<N>`), and `bxdp truncate-probe` (raw `truncate(2)` syscall) in `apps/bxdp/{lsm_net,main,package}.blood`,
  plus Rung 6 shifted-BTF CO-RE `msghdr` + exfil taint VM test in `compiler/check/ebpf_tests.blood` (`27/27`).

### Verified on a real kernel

Gate 19 attaches the single 15-hook `bee_lsm.o` (`attached 15 hooks (lsm/file_open..)`) with
`--scope $xcgid:enforce:7` (`NET | FS_WRITE_DEFAULT_DENY | EXFIL`), exercises unconnected UDP
`sendto` allow/deny, `rmdir`, `mknod`, `symlink`, raw `truncate(2)`, `ftruncate(2)` (both allowed
path and inherited `fd:3` on read-only `/x_work/ro/f` independently of `file_open`), `chown`,
hardlink-escape `ln /x_work/ro/f /x_work/hardlink_escape`, and live exfiltration taint latching:

```
# gate 19 (rung 6: all 15/15 bee hooks + socket_sendmsg + dentry walk + exfiltration taint correlation)
rung6 full-15-hook + exfil cgroup id: 432
rung6 15-hook + exfil verdicts: SOK=ALLOW SNO=DENY RMD=DENY MKN=DENY SYM=DENY PTR=DENY FTOK=ALLOW FTRO=DENY CHW=DENY LNK=DENY PRE=ALLOW SENS=ALLOW CEX=DENY SEX=DENY
AUDIT op=sendmsg decision=denied access=unknown errno=-1 cgid=432 exec_cgid=432 pid=363 tgid=363 ts_ok=1 target=127.0.0.1:18081
AUDIT op=path_rmdir decision=denied access=write errno=-13 cgid=432 exec_cgid=432 pid=364 tgid=364 ts_ok=1 target=/x_work/ro/dir
AUDIT op=path_mknod decision=denied access=write errno=-13 cgid=432 exec_cgid=432 pid=365 tgid=365 ts_ok=1 target=/x_work/ro/fifo
AUDIT op=path_symlink decision=denied access=write errno=-13 cgid=432 exec_cgid=432 pid=366 tgid=366 ts_ok=1 target=/x_work/ro/sym
AUDIT op=path_truncate decision=denied access=write errno=-13 cgid=432 exec_cgid=432 pid=367 tgid=367 ts_ok=1 target=/x_work/ro/f
AUDIT op=file_truncate decision=denied access=write errno=-13 cgid=432 exec_cgid=432 pid=369 tgid=369 ts_ok=1 target=/x_work/ro/f
AUDIT op=path_chown decision=denied access=write errno=-13 cgid=432 exec_cgid=432 pid=370 tgid=370 ts_ok=1 target=/x_work/ro/f
AUDIT op=path_link decision=denied access=write errno=-13 cgid=432 exec_cgid=432 pid=371 tgid=371 ts_ok=1 target=/x_work/ro/f
AUDIT op=exfil decision=denied access=unknown errno=-1 cgid=432 exec_cgid=432 pid=373 tgid=373 ts_ok=1 target=127.0.0.1:18080
AUDIT op=exfil decision=denied access=unknown errno=-1 cgid=432 exec_cgid=432 pid=374 tgid=374 ts_ok=1 target=127.0.0.1:18080
RESULT: PASS rung1+2+3+4+5+6
```

All 19/19 kernel gates pass on Linux 6.18.71 (Gate 18 compares Blood live on Linux 6.18.71
against unmodified Rust `bee-lsm` on `socket_connect` [4/4 304B `AuditRecord`s], against the
host-side Rust `bee_common::matcher` oracle on 10 `file_open` verdicts, and stacked Blood
`observe` vs `enforce` on 12 events). Gate 20 additionally verifies post-review security
hardening live on Linux 6.18.71: deep paths (>16 and >48 components), submount tmpfs hardlink
mount-prefix reconciliation, and observe/network-only scopes on unresolvable paths (`run-local-vm.sh`
now explicitly checks `RESULT: PASS` and exits non-zero on failure).

## Safety

`file_open_deny` denies **every** open unconditionally and must never be attached live — it would
make the host unusable. Rung 1 only *loads* it (verifier-accept proof). `file_open_scoped` (rung 2)
is the first safe-to-attach deny: keyed on `bpf_get_current_cgroup_id`, it leaves every task outside
the target cgroup untouched, so the gate attaches it live. `file_open_scoped_ancestor` extends that to
a whole subtree via `bpf_get_current_ancestor_cgroup_id`. `file_open_deny_write` (ctx-arg rung) and
`file_open_deny_write_via_addr` (field-address rung) are likewise cgroup-scoped on purpose: a *global*
write-deny would brick the host, so they policy only the target cgroup. Path-keyed deny (`bpf_d_path`
+ the bounded matcher) is rung 2's later helpers and rung 3.

## Run

```sh
# host: build the backend tool, driver, and fixtures
apps/bxdp/conformance/lsm/build.sh /tmp/lsm-rung1 bpfel

# easiest: boot a throwaway qemu guest here and run the gate (needs qemu; kernel+busybox via nix,
# or set KERNEL_BZIMAGE / BUSYBOX_STATIC_BIN). KVM + -cpu host recommended.
apps/bxdp/conformance/lsm/run-local-vm.sh /tmp/lsm-rung1

# or, inside your own disposable BPF-LSM guest (CONFIG_BPF_LSM=y, lsm=...,bpf, BTF present):
cd /tmp/lsm-rung1 && ./guest.sh
```
