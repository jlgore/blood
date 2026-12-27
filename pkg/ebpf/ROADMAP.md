# Blood eBPF Roadmap — Leaning Into Blood

This roadmap tracks the architectural, idiomatic, compiler-lowering, verification, and linter follow-ups identified in the `feat/ebpf-complete` deep code review. Each item is scoped as a self-contained, verifiable work unit that can be executed one at a time.

---

## Baseline: Correctness Fixes (Session 1)

| # | Area | Status | Summary |
|---|---|---|---|
| 0.1 | `compiler/asm/bpf/` | Done | Reject traps in BPF-to-BPF subprograms; default `trap_return` fail-closed (`TC_ACT_SHOT` (`2`) for TC classifiers, `-1` for LSM hooks, `0` otherwise); gate tracing/GPL helpers (`probe_read*`, `pid_tgid`, `uid_gid`, `comm`, `current_task`, `trace_printk`, `perf_event_output`, `CoreField(probe: true)`) by section & license (conservatively blocking tracing helpers on packet hooks for cross-kernel portability even where Linux 6.16+ relaxes specific hooks); make `bpf_fn_uses_packet_ctx` transitive. |
| 0.2 | `pkg/ebpf/` | Done | Tombstone `VmMap` slots on delete/LRU eviction (no dangling pointer aliasing); isolate callee `R6`–`R9` across subprogram calls; support `VM_XDP_BASE` packet writes; reject/fault unknown opcodes in `preverify_insns` & VM; bound `bpf_ringbuf_output` size; memoize call-depth DFS; standardize positive `KernelError.code`; add `map_close`/`prog_close` + `errdefer` mid-load cleanup. |
| 0.3 | `pkg/ebpf_linux/`, `apps/bxdp/` | Done | Resolve single non-`.text` entry program in `load_tc`, `load_tracing`, `check_firewall`, `tc_serve`, and `trace_demo`; replace all `union bpf_attr = {0}` with `memset` in `xdp.c`; clarify `blood_xdp_lookup` width-check boundary comment. |
| 0.4 | `apps/bxdp/` | Done | Capacity-aware safe `apply_rules` ordering (minimal obsolete slot release when `old ∪ new > 1,024`, otherwise zero-gap seed counters -> publish limits -> remove obsolete limits -> remove obsolete counters), immediate rollback on kernel update error, honest `map_dirty` reconciliation (including when the rules file later becomes malformed), and reason-based warning deduplication (`last_warn`); add clean `SIGINT`/`SIGTERM` shutdown via `std.sys.Signals` and nonblocking `Output` queues so `serve` and `tc_serve` never stall signal handling on blocked stdout/stderr pipes and run `defer`s cleanly. |

---

## Phase A — Quick Idiomatic Blood & API Wins (Done)

No compiler-lowering blockers. Each item uses Blood features already shipped in `v0.0.22`.

### A1. Clean Remaining `blood lint` Advice Findings — Done
- **Targets:** `pkg/ebpf/loader.blood`, `pkg/ebpf/elf.blood`, `pkg/ebpf/vm.blood`, `pkg/ebpf/derive.blood`, `pkg/ebpf/ebpf_tests.blood`, `compiler/asm/bpf/{inline,lower,resources}.blood`
- **Work:**
  - Rename stuttering public types (`ebpf.EbpfLoader` -> `ebpf.Loader`, `ebpf.EbpfObject` -> `ebpf.Object`) and sweep all callers/docs.
  - Rename `cfg` -> `config` on public functions (`VmKernel.set_config`, `vm_exec`).
  - Add `_le` endian suffixes to `internal.put_u16`/`put_u32`/`put_u64` and remove the 7 redundant `@overflow(wrap)` annotations in `pkg/ebpf/derive.blood`.
  - Add `@derive(Copy)` on `ebpf_tests.SampleValue`, replace `manual_for_else` in `inline.blood`/`lower.blood`, and switch `get_cloned` -> `get_view` in `lower.blood`/`resources.blood`.
- **Gate:** `blood lint pkg/ebpf/ pkg/ebpf_linux/ compiler/asm/bpf/ apps/bxdp/` reports 0 warnings and 0 advice.

### A2. Replace Raw Booleans, Sentinels, Errnos, and Units With Blood Types — Done
- **Targets:** `pkg/ebpf/{isa,asm,btf,core,elf,vm,loader}.blood`, `pkg/ebpf_linux/{xdp,maps,tc,tracing}.blood`, `apps/bxdp/daemon.blood`
- **Work:**
  - Introduce `Endian { Little, Big }` (replaces `big_endian: bool` everywhere), `UpdateMode { Any, CreateOnly, ExistOnly }` (replaces `BPF_ANY`/`BPF_NOEXIST`/`BPF_EXIST` `u64` flags), `BtfKind` enum (replaces `BTF_KIND_*` `u32` constants and raw `8 | 9 | 10 | 11 | 18` matches), and `XdpAction` / `TcxAction` enums. *(Structured `Errno` enum deferred to Phase B alongside `Kernel.Linux`.)*
  - Replace overlapping bool params (`validate_object`, `load_maps`) with a `ProgramKind` enum (`Xdp`, `Tc`, `Tracing { attach_kind, attach_btf_id }`).
  - Replace mutually exclusive bool/int flags in `FieldMeta` and `CoreLeaf` with a sum type (`FieldKind { Scalar, Pointer, Array, FlexibleArray, Bitfield }`).
  - Replace `timeout_ms: i32` and nanosecond integer literals (`1_000_000_000u64`, `250_000_000u64`) with `std.time.Duration` / `Option<std.time.Duration>`.
  - Replace raw ASCII literals (`48..57`, `58`, `65..90`, `97..122`) in `core.blood`, `xdp.blood`, and `tracing.blood` with char literals (`'0'`, `'9'`, `':'`, etc.).
  - Replace generic `MalformedBtf { reason }` / `SampleMismatch { reason }` string errors with structured error variants so callers/tests never match on error text.

### A3. Seal `CompiledProgram` as an Opaque Proof Type — Done
- **Targets:** `pkg/ebpf/{asm,elf,loader,vm}.blood`, `pkg/ebpf_linux/{xdp,maps}.blood`
- **Work:**
  - Make `CompiledProgram` fields `priv` with read-only accessors (`insns_view()`, `relocs_view()`, `section()`, `name()`, `prog_type()`, `license()`), constructed only through `ProgramBuilder.build()` or a validating `CompiledProgram.from_verified(...)`.
  - Eliminate redundant `preverify_insns` calls across the 6 call sites (especially inside `vm_exec`, which currently re-verifies on every packet execution).

### A4. Use Fieldless `@derive(Copy)` Enums in Kernel-Target BPF Programs Today — Done
- **Targets:** `compiler/drive/build/bpf.blood`, `pkg/ebpf/{isa,flow}.blood`, `apps/bxdp/{firewall,tcp}.blood`
- **Work:**
  - Allow ABI-matching `ebpf.XdpAction` return types on `xdp` BPF entry functions in `compiler/drive/build/bpf.blood` (rejecting mismatched enums such as `ebpf.TcxAction` or user enums whose ordinals do not match kernel verdicts; lowering already supports fieldless `Copy` enums in `compiler/asm/bpf/lower.blood`).
  - Switch `firewall()` from raw `2u32`/`1u32` returns to `ebpf.XdpAction`, and switch `tcp_tracker()` from raw `0xffffffffu32` to `u32` via `ebpf.TcxAction.Next.code()`.
  - Refactor `pkg/ebpf/flow.blood`: replace raw states `1..7` and magic decimal match table (`514u64`, `786u64`, `2833u64`, ...) with readable `TcpState` / `UdpTransition` / `Direction` enums, and unify identical `UdpFlow` / `TcpFlow` tuple types.

### A5. Reuse Blood `std` and `pkg` Instead of Reimplementing — Done
- **Targets:** `apps/bxdp/{main,daemon,tc_cli,sim,core/conformance}.blood`, `pkg/ebpf/{elf,endian,vm,btf,core}.blood`, `pkg/ebpf_linux/{xdp,tc,tracing,maps}.blood`, `pkg/binfmt/elf64.blood`
- **Work:**
  - Migrated `apps/bxdp/main.blood` from hand-rolled positional parsing + `USAGE` string to `std`'s `@derive(cli.Command)` + `@derive(cli.Value)` + `cli.parse_bytes` + `cli.report` (preserving every subcommand, repeatable `--global NAME=U64` before/after subcommands, `core-module OBJECT MODULE|--auto [OUTPUT]`, `--help` exit 0, and invalid usage exit 2), with CLI unit tests in `apps/bxdp/daemon_tests.blood`. (`cli` lives in `std/cli/`, requiring no extra package dependency.)
  - Replaced hand-rolled `source_key` and `source_address` IPv4 parsing/formatting in `apps/bxdp/daemon.blood` with `std.sys.Ipv4Addr.parse` and `std.sys.Ipv4Addr.from_bits(...).text()`.
  - Exported standard ELF64 constants (`EM_BPF`, `SHT_*`, `SHF_*`, `STB_GLOBAL`, `STT_*`) from `pkg/binfmt/elf64.blood` and reused them across `pkg/ebpf/{elf,endian}.blood` and `apps/bxdp/core/conformance.blood` (eliminating private duplicates and magic `bytes[5] == 2` checks).
  - Replaced custom `bytes_eq` and byte-by-byte copy loops in `pkg/ebpf/{vm,elf,endian}.blood` with slice `==`, `.to_vec()`, and `Vec.filled`; removed redundant `std.bytes.of_str(s)` temporary `Vec<u8>` allocations across `pkg/ebpf/`, `pkg/ebpf_linux/`, and `apps/bxdp/` where `str` auto-borrows `[u8]`.
  - **Intentional deferrals (documented):**
    - **`pkg/watch` vs `serve` 250 ms rules-file polling:** Kept `serve`'s 250 ms `read_regular_bounded_nofollow` poll inside the existing 100 ms `wait_rings` loop. `pkg/watch` is a recursive directory-tree watcher (`IN_ONLYDIR` + `DirSlab` + `walk.Ignore`) whose internal `epoll` fd cannot be multiplexed with `prog.wait_rings("drops", "flow_events", ...)`, would require watching the entire parent directory recursively (subject to inotify watch limits and overflow rescans), and would still need `read_regular_bounded_nofollow` to enforce symlink rejection and content comparison.
    - **`apps/bxdp/output.c` detached pthread log writer:** Kept the small C bridge (`output.c`, 67 LOC) because Blood's `std.tasks` runs on a fixed worker pool where a blocked `write()` to a stalled stdout/stderr pipe could occupy a worker thread and starve scheduling, whereas a detached OS pthread reading from a bounded `SOCK_SEQPACKET` `socketpair` with `MSG_DONTWAIT | MSG_NOSIGNAL` holds zero Blood heap/FD ownership and guarantees `serve`/`tc_serve` never stall signal handling or policy reloads. Revisit once Blood offers non-blocking/dedicated-OS-thread stdio sinks (tracked as a runtime-gap note).

---

## Phase B — Blood-Native Effects & Ownership Redesign (Done)

The highest-leverage changes for making eBPF feel truly native to Blood.

### B1. Unify Userspace on `service ebpf.Kernel` — Done
- **Targets:** `pkg/ebpf/{isa,loader}.blood`, `pkg/ebpf_linux/{kernel,xdp,maps,tc,tracing,xdp.c}.blood`, `apps/bxdp/{firewall_demo,tc_demo,packet_demo,trace_demo,differential,sim,daemon}.blood`
- **Work:**
  - Implemented `pub layer Kernel.Linux: ebpf.Kernel` in `pkg/ebpf_linux/kernel.blood` backed by real Linux `bpf()` syscalls, persistent ringbuf `mmap`, owned links, and automatic scope-exit cleanup.
  - Parameterized `ebpf.Kernel.VmWith(config)` alongside `ebpf.Kernel.Vm` so VM runs configure clock, CPU, PID/TGID, and `current_task` through the service boundary; kept direct `*_vm` methods for `--engine vm` tests where `std.sync.Mutex`-backed layers are unavailable.
  - Added structured `ebpf.Errno` (`Error.errno()`), extracted `ebpf_linux.BtfSource` (`BtfSource.Sysfs`) for CO-RE BTF discovery, collapsed `firewall_demo`, `tc_demo`, `packet_demo`, `trace_demo`, and `differential` onto effect-polymorphic helpers, and removed `std.os.Libc` from public `ebpf_linux`/`bxdp` signatures.

### B2. Linear Resource Handles, `errdefer`, and Typed Map Specs — Done
- **Targets:** `pkg/ebpf/{resources,loader}.blood`, `pkg/ebpf_linux/{xdp,maps,tc,tracing,kernel}.blood`, `apps/bxdp/{daemon,tc_cli,sim,firewall_demo,tc_demo,trace_demo,demo,differential}.blood`
- **Work:**
  - Converted `Link`, `Program`, `Xdp`, `Tc`, `Tracing`, `OwnedMap`, `RingMapping`, `ebpf.Ebpf`, and `ebpf.Link` into explicit `linear struct` types (with `Program` as the shared underlying linear container wrapped by `Xdp`/`Tc`/`Tracing`, eliminating raw `fd: i32`, `ring: u64 = 0`, and `directory: i32 = -1` sentinels and preventing accidental cloning/use-after-close).
  - Replaced manual `try`/`catch` descriptor cleanup in `pkg/ebpf_linux/maps.blood` with `errdefer`.
  - Extended `@derive(ebpf.KernelMap)` and `@derive(ebpf.Ring)` to emit `T.spec() -> MapDef`, `T.map_ref() -> MapRef<K, V>` (carrying `map_type: Option<MapType>`), and `T.ring_ref() -> RingRef<T>` so `Ebpf`, `Program`/`Xdp`/`Tc`/`Tracing`, and `apps/bxdp/` look up/update/delete maps and poll rings with compile-time key/value width and map-kind checks.

### B3. BPF-Side Typed Effects (`needs { ebpf.Packet, ebpf.Clock, ... }`) — Done
- **Targets:** `pkg/ebpf/{effects,flow,ebpf_tests}.blood`, `compiler/asm/bpf/inline.blood`, `compiler/check/ebpf_tests.blood`, `apps/bxdp/{firewall,packet,tcp,trace}.blood`
- **Work:**
  - Modeled kernel-side capabilities in `pkg/ebpf/effects.blood` as real Blood services (`ebpf.Packet`, `ebpf.TcSkb`, `ebpf.Clock`, `ebpf.Task`, `ebpf.ProbeRead`), zero-overhead BPF layers (`*.Bpf`), Linux context bundles (`ebpf.XdpBpf`, `ebpf.TcBpf`, `ebpf.TracingBpf`), and pure-Blood host test layers (`Packet.Bytes`, `TcSkb.Fixed`, `Clock.Fixed`, `Task.Fixed`, `ProbeRead.Memory`).
  - Restricted single-block `.Return` splicing in `compiler/asm/bpf/inline.blood` to thin forwarding wrappers (zero non-param stack slots, scalar-only types, at most 1 forwarded call, exempt from the 64-call general helper budget under a separate generous cap) while keeping general helpers on the multi-block path so the block-granular frame planner reuses stack homes with no call-budget or stack-home regressions.
  - Migrated `apps/bxdp/{firewall,packet,tcp,trace}.blood` and `pkg/ebpf/flow.blood` helpers onto explicit `needs { ... }` + `provide { XdpBpf | TcBpf | TracingBpf }`, verified compile-time rejection of wrong-context capability calls (`Task` inside `XdpBpf`), and added host-vs-VM parity tests.

### B4. Typed Intrinsic Protocol & `pkg/binfmt` ELF Writer — Done
- **Targets:** `pkg/ebpf/{intrinsic,resources,header,core,elf,endian}.blood`, `compiler/asm/bpf/{resources,packet,lower,inline,opt}.blood`, `pkg/binfmt/{elf64_writer,elf64_tests}.blood`
- **Work:**
  - Added canonical typed intrinsic protocol definitions in `pkg/ebpf/intrinsic.blood` (`BpfIntrinsic`, `MapOp`, `ResourceOp`, `HeaderOp`, `CoreReloKind`, `CoreFieldShape`/`CoreFieldSpec`, `CoreFieldPath`, `CoreQueryDescriptor`) shared directly by `pkg/ebpf/` derivers and `compiler/asm/bpf/`, eliminating ad-hoc string mini-DSLs (`"lru_hash_try_get"`, `"@array:...#probe"`, `"|/"`) and magic integer kinds (`0..12`) with fail-closed validation and round-trip tests.
  - Extracted the generic LE/BE ELF64 `ET_REL` object writer (`Elf64RelObject`, `Elf64StrTab`, `Elf64Sym`/`Rel`/`Rela` codecs) into `pkg/binfmt/elf64_writer.blood` with LE/BE round-trip and negative tests, and refactored `pkg/ebpf/elf.blood` and `pkg/ebpf/endian.blood` to build BPF `.o` objects directly on `pkg/binfmt`.

---

## Phase C — Compiler Lowering, Verification & Linter Upgrades (Done)

### C1. Lower Small `Copy` Payload Enums (`Option<T>`) in `compiler/asm/bpf/` — Done
- **Targets:** `compiler/asm/bpf/{lower,inline,opt,packet,resources}.blood`, `pkg/ebpf/{packet,header,resources,effects,flow,intrinsic}.blood`, `apps/bxdp/{firewall,packet,tcp}.blood`
- **Work:**
  - Extended `bpf_type_size_align` and enum lowering in `compiler/asm/bpf/lower.blood` to lower stack-allocated `Copy` tagged unions (discriminant + payload within the 512-byte BPF stack budget), including `Option<T>`, `Result<T, E>`, and field-carrying `Copy` enums.
  - Migrated BPF APIs off C sentinels and validity-flag structs: `xdp_u8/be16/be32` -> `Option<u8>` / `Option<u16>` / `Option<u32>` (retired `XDP_MISSING`), `KernelMap.try_get` / `cas` -> `Option<u64>` (retired `MapRead`), and `Header.read` / `take` -> `Option<T>` (retired `T.Decoded`).

### C2. Lower `Copy`-Error `fails { E }`, Array Indexing, and Struct Map/Ring Values — Done
- **Targets:** `compiler/asm/bpf/{lower,inline,opt,packet,resources}.blood`, `pkg/ebpf/{resources,header,protocol,intrinsic}.blood`, `apps/bxdp/{firewall,packet,daemon,sim,differential,firewall_demo}.blood`
- **Work:**
  - Lowered `fails { E }` (for small `Copy` error types) as early-return tagged results inside BPF functions so packet parsers compose with `?` and `try { ... } catch { Truncated => .Pass }` while preserving fail-closed rejection on fallible BPF entry functions.
  - Lowered bounds-checked fixed array indexing (`[u8; N]`) so `Ethernet` uses real `[u8; 6]` MAC arrays instead of split `dst_hi: u32, dst_lo: u16` fields.
  - Enabled `@repr(C)` `Copy` struct values in `KernelMap` and mixed-width `@repr(C)` fields in `Ring` (`Limit { rate, burst }`, `DropEvent`, `FlowEvent`), eliminating `u64`-only restrictions and manual `(burst << 32) | rate` bit-packing.

### C3. Lean Into Blood's Verification Stack & C Sanitizer CI — Done
- **Targets:** `pkg/ebpf/{verify_tests,flow,core}.blood`, `apps/bxdp/{verify_tests,firewall}.blood`, `.github/workflows/ebpf.yml`
- **Work:**
  - Model-checked `ebpf.net.TcpFlow.observe`, `UdpFlow.observe`, and GCRA `Buckets.consume` (including CAS contention, clock wrap, burst clamping, and expiry) using `pkg/verify` (`verify.Spec.explore`, bounded state spaces).
  - Added `std.Tape` property-based fuzz tests (with shrinking) for `preverify_insns`, `parse_object`, `parse_btf_types`, and `parse_core_object`.
  - Added runtime `@budget(max_heap_allocs: 0)` test guards for hot decoding, lookup, transition, and CO-RE matching paths (`Struct.from_ebpf_bytes` codecs, `udp_flow_step`/`tcp_flow_step`, `decode_insn`/`preverify_opcode`, `core_leaf_compatible`/`core_base_eq`/`bit_window`/`core_leaf_alternate_window`, `VmMap.find_entry`, and `bxdp` `gcra_next_finish` + `Limit`/`DropEvent`/`FlowEvent` decoders).
  - Added Clang ASan/UBSan + `-Wall -Wextra -Werror` C11 bridge harness and `blood test --asan` / `--ubsan` runs for `pkg/ebpf_linux/xdp.c` and `apps/bxdp/output.c` in `.github/workflows/ebpf.yml`.

### C4. Close `blood lint` Blind Spots — Done
- **Targets:** `compiler/lint/{types,rules,lint_tests,api_idioms_tests}.blood`, `compiler/lint/rules/{api_idioms,service_wiring}.blood`, `compiler/drive/lint/{graph,run}.blood`, `pkg/ebpf/{asm,vm,loader}.blood`, `apps/bxdp/{daemon,tc_cli,sim,main}.blood`, `.github/workflows/ebpf.yml`
- **Work:**
  - Widened `AmbientLibc` from `pkg/http/` & `pkg/ui/` to all of `pkg/` and `apps/` (skipping `std/` and test files) and eliminated the last `std.os.Libc` uses in `apps/bxdp/{daemon,tc_cli,sim,main}.blood`.
  - Extended `BoolParamFlag` to flag single boolean mode parameters (`big_endian`, `native`, `is_*`, `*_mode`, excluding setters/toggles) and structs with mutually-exclusive `is_*` boolean flag clusters; migrated `ProgramBuilder.endian` from `to_be: bool` to `endian: Endian`.
  - Added five semantic lint rules (`manual_errdefer`, `raw_handle_field`, `raw_duration_unit`, `raw_errno_literal`, and whole-branch `test_only_service`) with positive and negative test coverage in `compiler/lint/api_idioms_tests.blood` and `ok: 0 lint findings` on `pkg/binfmt/elf64*.blood`, `pkg/ebpf/`, `pkg/ebpf_linux/`, `compiler/asm/bpf/`, `compiler/drive/build/bpf.blood`, `apps/bxdp/`, and the new/modified lint rule files (`compiler/lint/rules.blood`, `compiler/lint/rules/api_idioms.blood`, `compiler/lint/rules/service_wiring.blood`, `compiler/lint/api_idioms_tests.blood`).
  - Added an inline FFI symbol count (`<= 24` total, `0` in `pkg/ebpf/`) and C bridge line count (`<= 499` total, `0` in `pkg/ebpf/`) ratchet plus branch-built `blood-ebpf lint` zero-finding enforcement to `.github/workflows/ebpf.yml`.

---

## Subagent Execution Playbook

When tackling any item above one at a time in `/home/jg/git/blood`:

```sh
# Fast inner loop (VM-compatible suites)
~/.blood/bin/blood test --engine vm pkg/ebpf/ compiler/asm/lower_bpf_tests.blood

# Native suites (Linux/FFI/compiler-check/differential)
# Set BLOOD_CC explicitly if `clang` is not on your default PATH.
BLOOD_CC="${BLOOD_CC:-$(command -v clang)}" \
  ~/.blood/bin/blood test --engine native \
  compiler/check/ebpf_tests.blood \
  compiler/drive/build/bpf_tests.blood \
  compiler/eval/ebpf_differential_tests.blood \
  pkg/ebpf_linux/ \
  apps/bxdp/daemon_tests.blood

# Finish gate
~/.blood/bin/blood check pkg/ebpf/ pkg/ebpf_linux/ compiler/asm/bpf/ compiler/drive/build/bpf.blood apps/bxdp/
~/.blood/bin/blood lint  pkg/ebpf/ pkg/ebpf_linux/ compiler/asm/bpf/ compiler/drive/build/bpf.blood apps/bxdp/

# Phase Tear battle-test gate (rebuild blood-bpf + bxdp + .bpf.o, then run 600 Tear trials)
BLOOD_CC="${BLOOD_CC:-$(command -v clang)}" ~/.blood/bin/blood build --dev blood.drive.main -o target/blood-bpf
BLOOD_CC="${BLOOD_CC:-$(command -v clang)}" ~/.blood/bin/blood build --dev bxdp.main -o target/bxdp
mkdir -p target/bpf-tear
./target/blood-bpf build bxdp.firewall --target bpfel --bpf-section xdp -o target/bpf-tear/firewall.bpf.o
./target/blood-bpf build bxdp.tcp_tracker --target bpfel --bpf-section tc -o target/bpf-tear/tcp.bpf.o
(cd apps/bxdp/tear && bun run test)
```
