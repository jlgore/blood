# Universal eBPF & LSM Architecture Plan for Blood

## Goal

Move Blood's eBPF stack (`pkg/ebpf`, `pkg/ebpf_linux`, `compiler/asm/bpf`, `compiler/drive/build/bpf.blood`) from **per-feature vertical wiring** (adding individual helpers, map kinds, and hooks one at a time to track specific consumers like `bee`) to a **generic, Linux-data-driven eBPF platform** capable of targeting every Linux eBPF program type, hook, helper, kfunc, map type, and CO-RE kernel struct without further compiler or loader changes.

---

## Why the Current Architecture Doesn't Scale

Today, adding a single new kernel capability touches 4–6 layers by hand:

1. **Helpers & intrinsics:** a new enum variant in `pkg/ebpf/intrinsic.blood` (`BpfIntrinsic`), a host stub in `pkg/ebpf/packet.blood`, a `Helper` variant in `pkg/ebpf/isa.blood`, lowering + preservation arms in `compiler/asm/bpf/{lower,inline,opt}.blood`, and a hardcoded allowlist branch in `bpf_check_helper_allowed`.
2. **Map types:** explicit whitelists in `pkg/ebpf/resources.blood`, `pkg/ebpf_linux/maps.blood`, and `pkg/ebpf_linux/kernel.blood`; legacy 20-byte `maps` entries with `btf_key_type_id = 0` / `btf_value_type_id = 0` (which blocks kernel local-storage maps, spinlocks, timers, `struct_ops`, and mmap'd globals).
3. **Program & attach types:** small magic integers (`attach_kind = 1|2|3`) in `pkg/ebpf_linux/xdp.c`, separate loader handles (`Xdp`, `Tc`, `Tracing`, `TracingGroup`), and an incomplete `Kernel.Linux` layer that rejects `Lsm`, `Tracing`, and `PerCpuArray`.
4. **Kernel structs & hooks:** hand-written `@derive(ebpf.CoreField)` projections with manually aligned unified layouts (`BundleFileMode`/`BundleFilePath`/`BundleFileInode`) and fixed `ctx_arg0..4` intrinsics.

Linux eBPF is already **self-describing** through `<linux/bpf.h>`, `/sys/kernel/btf/vmlinux`, standard BTF-defined `.maps`, `BPF_PSEUDO_KFUNC_CALL`, and `BPF_LINK_CREATE`. Blood already has the hardest foundations — a pure-Blood BIR→eBPF backend, ELF64 writer (`pkg/binfmt`), BTF encoder/decoder (`pkg/ebpf/btf.blood`), v6.12-conformant CO-RE relocator, and `BTF_FUNC_GLOBAL` subprogram support. Six generic mechanisms finish the platform.

---

## Target Architecture

```mermaid
flowchart TD
    UAPI["Linux UAPI (linux/bpf.h)"] -->|"one-time / release codegen"| Helpers["pkg/ebpf/uapi/ (all ~211 helpers + prog-type gate table)"]
    VMLINUX["/sys/kernel/btf/vmlinux (+ module BTF)"] -->|"blood-bpf-bindgen"| Bindings["Generated kernel structs, ~200+ LSM/fentry hooks, kfuncs"]

    Helpers --> UserCode["Blood BPF Program (needs { LsmBpf | XdpBpf | CgroupBpf | ... })"]
    Bindings --> UserCode

    UserCode --> Compiler["compiler/asm/bpf (Generic Helper ABI, Kfunc externs, Typed BPF Pointers, BPF_PSEUDO_FUNC, CPUv4)"]
    Compiler --> ELF["Standard ELF64 .bpf.o (multi-section, BTF .maps, .rodata/.data/.bss, .BTF, .BTF.ext)"]

    ELF --> Loader["Unified ebpf.Loader + service ebpf.Kernel"]
    Loader --> VM["Kernel.Vm (pure-Blood simulator + host effect tests)"]
    Loader --> Linux["Kernel.Linux (generic BPF_PROG_LOAD, BPF_LINK_CREATE, BTF maps, fd_array)"]
```

---

## Phase 0 — Baseline Consolidation (Prerequisite)

Before opening new architectural tracks, collapse current branch fragmentation into one clean `dev` baseline.

- **Targets:** `~/git/blood` (`dev`, `chore/sync-upstream-a32e09aa2`), `~/git/blood-phase-d` (`refactor/ebpf-phase-d`), `.github/workflows/ebpf.yml`
- **Work:**
  1. Finish or commit the in-progress VM hash/LRU perf changes on `chore/sync-upstream-a32e09aa2` (`pkg/ebpf/{vm,bench_tests,verify_tests,README.md}`).
  2. Rebase/merge `refactor/ebpf-phase-d` (supervised LSM harness shutdown, streaming typed audits, typed section requests, centralized helper restrictions, `EPERM` probe reporting) and `chore/sync-upstream-a32e09aa2` onto `dev`.
  3. Extend `.github/workflows/ebpf.yml` to compile the full multi-hook LSM bundle (both `bpfel` and `bpfeb`) so regressions in multi-section BTF / `func_info` / CO-RE are caught on every PR.
- **Gate:**
  - All existing VM, native, differential, CO-RE v6.12, ASan/UBSan, and `blood lint` checks pass on `dev`.
  - All 22 local KVM gates in `apps/bxdp/conformance/lsm/run-local-vm.sh` pass on `dev`.

---

## Phase 1 — Generic Helper ABI & Generated UAPI Catalog

**Goal:** Support all ~211 Linux UAPI BPF helpers with **zero per-helper compiler code**.

- **Targets:**
  - `pkg/ebpf/uapi/helpers.blood` (new, generated from `<linux/bpf.h>`)
  - `pkg/ebpf/uapi/prog_caps.blood` (new, `(helper_id, prog_type) -> HelperPolicy` table)
  - `pkg/ebpf/{intrinsic,isa,packet}.blood`
  - `compiler/asm/bpf/{lower,inline,opt,resources}.blood`
  - `tools/gen-bpf-uapi.py` (or Blood generator script)
- **Work:**
  1. **Generic helper declaration protocol:** introduce an attribute/marker for BPF helper calls carrying `(id: i32, arg_abi: [ArgAbi; 0..5], ret_abi: RetAbi, flags: HelperFlags)` where:
     - `ArgAbi` = `Scalar | ConstImm | StackPtr { size_arg } | MapFd | MapValPtr | CtxPtr | NullablePtr`
     - `HelperFlags` = `GPL_ONLY | SLEEPABLE_ONLY | TRACING_ONLY | PKT_WRITE`
  2. **Single compiler lowering path:** replace the per-helper match arms in `compiler/asm/bpf/lower.blood` (`KtimeNs`, `PidTgid`, `UidGid`, `CpuId`, `CurrentTask`, `CurrentCgroupId`, `CurrentAncestorCgroupId`, `DPathLen`, `ProbeReadU*`) with one generic helper emitter that marshals `R1..R5` according to `ArgAbi`, validates `HelperFlags` against the active section's `ProgType` + license + sleepable flag via the generated table, and emits `BPF_CALL imm=id`.
  3. **Generalize context args:** replace `ctx_arg0`..`ctx_arg4` with `ctx_arg(const idx: u32)` supporting `0..=11` (full Linux BPF trampoline argument count).
  4. **Preserve ergonomics:** keep existing `ebpf.ktime_ns()`, `ebpf.current_cgroup_id()`, `ebpf.Packet`, etc. as thin inline wrappers over the generated `uapi` helpers so no callers break.
  5. **VM extensibility:** add a pluggable `VmHelperHandler` hook on `VmConfig` so tests can stub any helper ID in the VM without editing `pkg/ebpf/vm.blood` for every new UAPI helper.
- **Gate:**
  - Compiler & VM tests covering 0-arg, 1–5-arg, stack-pointer, map-FD, and map-value-pointer helpers through the generic path.
  - Compile-time refusal tests for GPL-only helpers under non-GPL licenses and tracing-only helpers in XDP/TC sections.
  - Zero regressions across existing `bxdp` XDP, TC, tracing, and LSM programs; `blood lint` reports 0 findings.

---

## Phase 2 — Table-Driven Linux Loader, Generic `BPF_LINK_CREATE` & Unified `ebpf.Kernel`

**Goal:** Load and attach **any** Linux eBPF program type (including sleepable `lsm.s/*`, `fmod_ret/*`, `cgroup/*`, `uprobe/*`, `iter/*`, `netfilter`, `struct_ops/*`) through one unified API.

- **Targets:**
  - `pkg/ebpf/isa.blood` (complete `ProgType`, `AttachType`, `ProgLoadFlags`, `SectionSpec` table)
  - `pkg/ebpf/loader.blood` (`service ebpf.Kernel` extensions for multi-program load, BTF/func_info, typed `AttachTarget`)
  - `pkg/ebpf_linux/xdp.c` (replace bespoke load/attach wrappers with generic `BPF_PROG_LOAD` + `BPF_LINK_CREATE` primitives)
  - `pkg/ebpf_linux/{kernel,maps,tracing,xdp,tc}.blood`
- **Work:**
  1. **Complete `ProgType` & `AttachType` UAPI enums** in `pkg/ebpf/isa.blood` (all Linux `BPF_PROG_TYPE_*` and `BPF_ATTACH_TYPE_*` constants plus `BPF_F_SLEEPABLE` and other `prog_flags`).
  2. **Single declarative section table** (mirroring libbpf's `section_defs[]`) mapping section prefixes to `(ProgType, Option<AttachType>, ProgLoadFlags, AttachKind)`:
     - Packet/net: `xdp`, `xdp.frags`, `tc`, `tcx/ingress`, `tcx/egress`, `socket`, `sk_lookup`, `sk_msg`, `sk_skb/*`, `sockops`, `netfilter`
     - Cgroup: `cgroup/inet4_connect`, `cgroup/inet6_connect`, `cgroup/bind4`, `cgroup/bind6`, `cgroup/sendmsg4`, `cgroup/sendmsg6`, `cgroup/getsockopt`, `cgroup/setsockopt`, `cgroup_skb/ingress`, `cgroup_skb/egress`, `cgroup/sysctl`, `cgroup/dev`
     - Tracing: `kprobe/*`, `kretprobe/*`, `uprobe/*`, `uretprobe/*`, `uprobe.s/*`, `tracepoint/*`, `raw_tp/*`, `tp_btf/*`, `fentry/*`, `fentry.s/*`, `fexit/*`, `fexit.s/*`, `fmod_ret/*`, `fmod_ret.s/*`, `perf_event`, `iter/*`, `iter.s/*`
     - Security & extensibility: `lsm/*`, `lsm.s/*`, `lsm_cgroup/*`, `struct_ops/*`, `struct_ops.s/*`
  3. **Generic C bridge in `pkg/ebpf_linux/xdp.c`:**
     - One `blood_bpf_prog_load(const struct blood_prog_load_opts *opts)` passing `prog_type`, `expected_attach_type`, `prog_flags`, `attach_btf_id`, `attach_btf_obj_fd`, `prog_btf_fd`, `func_info`, `line_info`, `fd_array`, and `log_buf`.
     - One `blood_bpf_link_create(const struct blood_link_create_opts *opts)` supporting `target_fd`/`target_ifindex`, `attach_type`, `flags`, `target_btf_id`, `iter_info`, `netfilter`, and `perf_event` / `uprobe_multi` / `kprobe_multi`.
     - Replacing bespoke `blood_xdp_load`, `blood_xdp_load_prog`, `blood_xdp_attach`, etc. keeps total C bridge LOC and FFI symbol count **flat or smaller** than the current ratchet (`<= 26` FFI symbols, `<= 567` C LOC).
  4. **Unify `ebpf_linux.Kernel.Linux`:**
     - Support multi-program objects, BTF `func_info` + `attach_btf_id` resolution, `PerCpuArray`, and `AttachTarget` directly inside `service ebpf.Kernel` / `ebpf.Ebpf`.
     - Make `ebpf_linux.Xdp`, `Tc`, `Tracing`, and `TracingGroup` thin typed facades over the unified core (retaining full backwards compatibility).
- **Gate:**
  - Unit tests for every section-table entry and `AttachTarget` encoding (VM + native).
  - Live KVM kernel gate verifying: `lsm/*`, `lsm.s/*` (sleepable LSM calling `bpf_copy_from_user`), `fmod_ret/*`, `tp_btf/*`, `cgroup/connect4`, `uprobe/*`, and `iter/task` all load, attach, execute, and cleanly detach via `Kernel.Linux`.
  - ASan/UBSan C bridge tests pass with `-Wall -Wextra -Werror`.

---

## Phase 3 — Standard BTF-Defined `.maps`, `.rodata`/`.data`/`.bss` & Universal Map Ops

**Goal:** Support **every** Linux BPF map type (especially kernel local-storage maps for LSM) and arbitrary-size global data sections.

- **Targets:**
  - `pkg/ebpf/btf.blood` (`BTF_KIND_VAR`, `BTF_KIND_DATASEC`, `BTF_KIND_DECL_TAG`, `BTF_KIND_TYPE_TAG`, `BTF_KIND_FWD`)
  - `pkg/ebpf/{elf,isa,resources,loader}.blood`
  - `compiler/asm/bpf/{lower,resources}.blood`
  - `pkg/ebpf_linux/{maps,kernel,xdp.c}`
- **Work:**
  1. **BTF-defined `.maps` emission & parsing:**
     - Emit standard libbpf/Aya-compatible BTF map definitions (`struct { int (*type)[KIND]; int (*max_entries)[N]; K *key; V *value; int (*map_flags)[FLAGS]; }` + `BTF_KIND_VAR` + `BTF_KIND_DATASEC(".maps")`) alongside ELF map symbols.
     - Keep legacy 20-byte `maps` parsing for backwards compatibility, while preferring BTF `.maps` when present.
     - Pass `btf_fd`, `btf_key_type_id`, `btf_value_type_id`, `inner_map_fd`, and `map_flags` to `BPF_MAP_CREATE`.
  2. **Remove the map-type whitelist:**
     - Support all Linux `bpf_map_type` IDs: `Hash`, `Array`, `ProgArray`, `PerfEventArray`, `PerCpuHash`, `PerCpuArray`, `LruHash`, `LruPerCpuHash`, `LpmTrie`, `ArrayOfMaps`, `HashOfMaps`, `DevMap`, `DevMapHash`, `SockMap`, `SockHash`, `CpuMap`, `XskMap`, `ReuseportSockArray`, `StackTrace`, `CgroupArray`, `Queue`, `Stack`, `SkStorage`, `InodeStorage`, `TaskStorage`, `CgrpStorage`, `RingBuf`, `UserRingBuf`, `BloomFilter`, `StructOps`, `Arena`.
     - Enforce per-map-kind invariants cleanly via a table (e.g., `TaskStorage`/`InodeStorage`/`SkStorage`/`CgrpStorage` require `BPF_F_NO_PREALLOC`, `max_entries == 0`, `key_size == 4`, and BTF key/value type IDs).
  3. **`.rodata` / `.data` / `.bss` global data maps (`BPF_PSEUDO_MAP_VALUE`):**
     - Replace `u64`-only `ld_const_u64` immediate patching for structured globals: compile `@ebpf.Global` structs/arrays into `.rodata`/`.data`/`.bss` ELF sections backed by internal single-entry `BPF_MAP_TYPE_ARRAY` maps (`BPF_F_MMAPABLE`, with `BPF_F_RDONLY_PROG` frozen after userspace init for `.rodata`).
     - Emit `LD_IMM64` with `src_reg = BPF_PSEUDO_MAP_VALUE (2)` + `R_BPF_64_64` relocations with non-zero section offsets.
  4. **Universal userspace map operations:**
     - Arbitrary-width `BPF_MAP_GET_NEXT_KEY` (replacing `blood_xdp_next_u32`).
     - Per-CPU value buffer sizing (`sysconf(_SC_NPROCESSORS_CONF)` / `possible` CPU mask, 8-byte aligned per-CPU stride) for `PerCpuArray`, `PerCpuHash`, and `LruPerCpuHash`.
     - Optional `BPF_MAP_LOOKUP_BATCH` / `BPF_MAP_UPDATE_BATCH` and `UserRingBuf` producer API.
- **Gate:**
  - Round-trip ELF + BTF `.maps` + `.rodata`/`.data`/`.bss` tests in `pkg/ebpf/` and `pkg/binfmt/`.
  - Live KVM kernel gate verifying: `TaskStorage` + `InodeStorage` + `SkStorage` + `CgrpStorage` inside LSM hooks, `LpmTrie` CIDR lookup, `ProgArray` tail call, `PerCpuHash` userspace read/write, `ArrayOfMaps` inner-map swap, and `.rodata` struct config read.
  - Cross-check Blood-emitted BTF `.maps` objects load cleanly with `bpftool prog load` / `libbpf` (interoperability proof).

---

## Phase 4 — Kfuncs (`BPF_PSEUDO_KFUNC_CALL`) & `fd_array`

**Goal:** Call any Linux kernel kfunc (core vmlinux or kernel module) with automatic BTF resolution.

- **Targets:**
  - `pkg/ebpf/{isa,btf,elf,loader}.blood`
  - `compiler/asm/bpf/{lower,inline,opt,resources}.blood`
  - `pkg/ebpf_linux/{kernel,maps,xdp.c}`
- **Work:**
  1. **Kfunc declaration & IR lowering:**
     - Recognize `@ebpf.kfunc("bpf_...")` extern functions (with optional `module: "..."` hint or automatic vmlinux/module search).
     - Emit `BTF_KIND_FUNC` with `BTF_FUNC_EXTERN` linkage and its `BTF_KIND_FUNC_PROTO` into the object's `.BTF`.
     - Emit `BPF_CALL` (`code = BPF_JMP | BPF_CALL`, `src_reg = 2` [`BPF_PSEUDO_KFUNC_CALL`], `imm = 0`, `off = 0`) plus an `R_BPF_64_32` relocation targeting the extern symbol.
  2. **Loader BTF resolution & `fd_array` patching:**
     - Resolve each extern kfunc symbol against `/sys/kernel/btf/vmlinux` (offset `0`), falling back to split module BTFs in `/sys/kernel/btf/<mod>` (opening a kernel BTF fd via `BPF_BTF_GET_FD_BY_ID` and placing it in `fd_array[1..N]`, patching `insn.off = idx`).
     - Patch `insn.imm = resolved_btf_id` and pass `fd_array` to `BPF_PROG_LOAD`.
     - Track `KfuncCall` relocations in `CompiledProgram` and `preverify_insns` (validating resolved non-zero BTF IDs before kernel load).
  3. **VM simulation:** allow `VmKernel` / `VmConfig` to register mock kfunc handlers by symbol name so kfunc-using programs remain testable without root/KVM.
- **Gate:**
  - Live KVM kernel gate exercising:
    - Acquire/release kfunc pair (`bpf_task_from_pid` + `bpf_task_release`),
    - Dynptr kfuncs (`bpf_dynptr_from_mem` + `bpf_dynptr_read` / `bpf_dynptr_slice`),
    - LSM kfunc (`bpf_path_d_path` or `bpf_verify_pkcs7_signature` if enabled in guest kernel).
  - Verifier rejection test confirming unclosed acquired kfunc references are caught by the kernel verifier.

---

## Phase 5 — Compiler Completeness: Typed BPF Pointers, Callbacks (`BPF_PSEUDO_FUNC`) & CPUv4 ISA

**Goal:** Remove the last structural compiler ceilings so Blood BPF programs look like idiomatic Blood rather than low-level `ByteMap` offset arithmetic.

- **Targets:**
  - `compiler/asm/bpf/{lower,inline,opt,resources,packet}.blood`
  - `pkg/ebpf/{isa,asm,vm,resources}.blood`
- **Work:**
  1. **First-class BPF pointer provenance:**
     - Model typed BPF pointers (`BpfPtr<T>` / `&T` / `&mut T`) with compile-time provenance (`Stack`, `MapVal`, `BtfTrusted`, `Packet`, `Dynptr`) in the BPF backend.
     - Allow passing `&local` / `&mut local` directly to helpers/kfuncs/subprograms and dereferencing typed fields on `MapVal` pointers with static bounds checks — retiring the need for manual `ByteMap.load_u8/16/32/64` offset arithmetic and enabling zero-copy `bpf_ringbuf_reserve` → field writes → `bpf_ringbuf_submit` / `discard`.
  2. **`BPF_PSEUDO_FUNC` callbacks:**
     - Support taking the address of a static BPF subprogram via `LD_IMM64` (`src_reg = BPF_PSEUDO_FUNC (4)`) + relocation, emitting its `BTF_KIND_FUNC` + `func_info` record.
     - Unlocks `bpf_loop(nr_loops, callback, ctx, flags)`, `bpf_for_each_map_elem(...)`, `bpf_timer_set_callback(...)`, and `bpf_find_vma(...)` — eliminating verifier state-explosion workarounds on bounded loops.
  3. **CPUv4 ISA completeness:**
     - Add `BPF_SDIV` / `BPF_SMOD` (`off = 1` on `BPF_DIV`/`BPF_MOD`) so signed `/` and `%` work natively on modern kernels (gated by `--bpf-cpu v3|v4`, defaulting to v3 for older kernels or v4 when targeting Linux 6.6+).
     - Add `BPF_MEMSX` (sign-extending loads), full `BPF_ATOMIC` (`xchg`, `cmpxchg`, `fetch_add/or/and/xor`), `BPF_JA32` (`BPF_JMP32 | BPF_JA` for large jump offsets > 32,767 insns), and `struct_ops` BTF/map emission (unlocking `sched_ext` and TCP congestion control in Blood).
- **Gate:**
  - Differential tests (`compiler/eval/ebpf_differential_tests.blood`) extended to cover signed div/mod, `BPF_MEMSX`, and atomic RMW ops.
  - Live KVM kernel gate verifying: `bpf_loop` over 1,000+ iterations, `bpf_for_each_map_elem`, zero-copy `ringbuf_reserve`/`submit`, and a minimal `struct_ops` registration (e.g. `tcp_congestion_ops` or `sched_ext_ops` if kernel has `CONFIG_SCHED_CLASS_EXT`).

---

## Phase 6 — `blood-bpf-bindgen` (BTF → Blood) & Composable Capability Effects

**Goal:** Eliminate hand-written kernel struct projections and hook boilerplate by generating them directly from kernel BTF, layered cleanly under Blood's effect system.

- **Targets:**
  - `tools/bpf_bindgen/` (new Blood CLI/package built on `pkg/ebpf/btf.blood`)
  - `pkg/ebpf/effects.blood`
  - `apps/bxdp/lsm/` (validation consumer)
- **Work:**
  1. **`blood-bpf-bindgen` CLI:** reads `/sys/kernel/btf/vmlinux` (or an offline `.btf` snapshot) using `pkg/ebpf/btf.blood` and emits:
     - **Kernel type bindings:** `@repr(C)` CO-RE projections for requested structs/unions/enums (automatically computing unified, non-overlapping local layouts per root struct, fixing the manual `BundleFile*` layout maintenance burden).
     - **Typed LSM & tracing hook stubs:** iterates every `bpf_lsm_*` and `btf_trace_*` `BTF_KIND_FUNC` + `BTF_KIND_FUNC_PROTO` in vmlinux BTF to emit typed hook parameter wrappers for **all ~200+ kernel LSM hooks** automatically.
     - **Typed kfunc bindings:** extracts kernel kfunc signatures from vmlinux BTF and emits `@ebpf.kfunc` stubs.
  2. **Composable Blood capability effects (`pkg/ebpf/effects.blood`):**
     - Define orthogonal kernel capability services: `Packet`, `Skb`, `SockAddr`, `Clock`, `Cgroup`, `Task`, `Path`, `LocalStorage`, `ProbeRead`, `UserRead`, `RingBuf`, `Sleepable`.
     - Compose standard zero-overhead context bundles (`XdpBpf`, `TcBpf`, `CgroupBpf`, `TracingBpf`, `LsmBpf`, `LsmSleepableBpf`, `SchedExtBpf`) alongside pure-Blood host test layers so users write unit-testable, capability-checked BPF programs for *any* hook family.
- **Gate:**
  - Generate bindings from the guest Linux 6.18 vmlinux BTF and compile a multi-hook LSM program using zero hand-written `CoreField` structs.
  - Host-layer unit tests + VM parity tests + live KVM kernel verification.

---

## Proof-of-Architecture Milestone (Decoupled from `bee`)

To prove Blood no longer has to track `bee` in the compiler or loader:

1. **Zero-compiler-change `bee` parity test:** implement `bee`'s PR #278 additions (`lsm/socket_setsockopt` + `WIRE_NET` CIDR matching via `LpmTrie` or `.rodata`/hash map) purely in user-level Blood code using Phases 1–3, without modifying `compiler/` or `pkg/ebpf_linux/`.
2. **Beyond-`bee` capability showcase** (all in pure user-level Blood, verified live on Linux 6.18+ KVM):
   - Sleepable `lsm.s/file_open` with `InodeStorage` caching + `bpf_path_d_path` kfunc,
   - `cgroup/connect4` + `LpmTrie` CIDR allowlist,
   - `bpf_loop`-backed variable-length path/pattern matcher (demonstrating verifier scalability beyond 8 rules),
   - Zero-copy `ringbuf_reserve`/`submit` audit streaming.

---

## Verification & Quality Guardrails Across Every Phase

- **Verifier-in-the-loop:** every phase has a live Linux KVM gate (extending `apps/bxdp/conformance/lsm/run-local-vm.sh` into a general `apps/bxdp/conformance/kernel/run-local-vm.sh` matrix). A feature that only passes `VmKernel` is not complete until a real Linux verifier accepts and executes it.
- **Standard ELF interoperability:** objects emitted in Phases 2–5 must be inspectable by `readelf` / `llvm-objdump` and loadable by `bpftool prog load` / `libbpf` in addition to Blood's own loader.
- **Blood-idiomatic discipline:**
  - `blood lint` remains at `ok: 0 lint findings` across `pkg/ebpf/`, `pkg/ebpf_linux/`, `pkg/binfmt/`, `compiler/asm/bpf/`, and `apps/bxdp/`.
  - C bridge (`pkg/ebpf_linux/xdp.c`) remains minimal, `-Wall -Wextra -Werror` clean, and exercised under Clang ASan + UBSan.
  - Hot-path decoding/matching retains `@budget(max_heap_allocs: 0)` guards, `pkg/verify` bounded model checks, and `std.Tape` fuzz coverage for every new ELF/BTF/CO-RE parser path.
