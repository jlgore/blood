# FFI, C ABI and WebAssembly

`extern service`, `@export`/`@c_fn`, `std.os.Libc` need `ffi: Ffi { symbols: [...] }` (exact/trailing `*`; `Libc` alone: `Ffi {}`). List Obj-C selectors/classes, `"_Block_copy"` (`@objc_block`), `"@indirect"` (not matched by `*`). External FFI deps (even indirect) need `Dep { allow_ffi: true }` or root `Grant { via, allow_ffi: true }`; callbacks in `allow_callbacks`. With `allow_ffi`, `main`/tests can `provide` a direct dep's service without `ffi`.

C build: `Ffi.{common,macos,linux,windows}` `Link`s: `c_sources`, `include_dirs`, `c_flags`, `libs`, `lib_dirs`, `frameworks`, `ld_flags`. Native `ld_flags`: `-pthread`, `-Wl,-rpath,<dir>`, `-L<dir>` (no space; in-package like `vendor/lib`, or under `/usr/lib`, `/usr/local/lib` or `/opt/homebrew/lib`) plus `windows`: `-Wl,/SUBSYSTEM:WINDOWS` and `-Wl,/DELAYLOAD:<name>.dll` (bare ASCII basename, <=64 B; auto-links `delayimp`). On macOS, `-Wl,-rpath,@loader_path/lib` finds a shared lib in `lib/` beside the binary. Linux `$ORIGIN` refused.

## Imports: `extern service`

`extern service S { fn op(p: T) -> R = "c_symbol" }`

- `x: [T]`/`mut x: [T]`: `(ptr, size_t)`. Prefix either or `x: Option<[T]>` with `@ptr`: flat `T *` (`.None` = `NULL`).
- Flat `@repr(C)` structs/tagged enums: `s: S` `const S *`, `mut s: S` `S *`, `move s: S` by value (`NSRange`); `@repr(transparent)` by value unless `mut`; returns by value (`@export` too).
- Scalar out-params: `mut x: T` passes non-null `T *` (no `std.Unsafe`) for ints, floats, `bool`, and non-generic, non-linear, non-overaligned fieldless `@repr(uN|iN)`/`@repr(C, uN|iN)` enums (`@export` too). Imports lend a stack copy, written back on success; `@export` checks `NULL`, disjointness and enum tags on entry. `Option<T>` is refused for scalars/fieldless enums: use `Option<MutPtr<T>>` for nullable `T *`, or `MutPtr<T>` for raw, aliased or C-retained non-null `T *`. Target-width ints like `CSize`: `mut` on imports only; not `MutPtr` pointees.
- Buffers free after last use even if C holds the ptr; keep to block end: `defer keep(v)` (`priv fn keep<T>(_v: T) {}`).
- `std.ffi.CStr`: NUL-terminated `const char *`; `c"..."` static; `from_str`/`from_bytes` need `std.mem.Arena`, fail `std.Malformed` on NUL.
- `fails { std.os.Errno }`: `< 0` fails with errno.
- `std.ffi.{Ptr, MutPtr}`: `from_raw`/`read`/`write`/arithmetic need `std.Unsafe` (local `ffi` only); `raw`/`null`/`is_null` don't. `CSize.from_u64`/`to_u64`.
- `@indirect fn op(fp: u64, p: T) -> R`: no `= "sym"` or varargs; calls `fp` (`0` traps; wasm32 also traps if `fp > std.u32.MAX`). Nest `provide { std.Unsafe } { provide { S } { ... } }` (not together; local `ffi`: root pkg's `main` matching manifest `entry` when set, test, or needs-free non-`signal_safe` export).
- Handles (C ptrs/`@objc`/`@objc_super`; `@objc_class` no `Option`): `@repr(transparent) struct H { priv raw: u64 }` (`priv` required; `pkg/objc`, 1-`priv`-variant `u64` enum). `NULL`/`nil` traps `assertion_failed`; use `Option<H>`.
- `@objc_block("once"|"repeatable") fn mk(f: A -> R) -> objc.ObjcBlock<fn(A) -> R>` (`OnceBlock` for `"once"`, no `fails`): closure param, `fn(...)` type arg. Linear 64-bit Darwin heap block; release: `objc.block_release`/`once_block_release` (`BlockSys`, `DarwinBlockRuntime`); `"once"` traps on reuse. Captures copyable (`"once"` also moves owned; no borrows/`mut`/`linear`/pinned/atomics/align>16); may run off-thread.

## Exports: `@export`, `@c_fn`

`@export("f") pub fn f(s: [u8], mut e: [u8]) -> i32`: non-generic, no `fails`, `needs` only non-`@indirect` `extern service`s. Needs-free (non-fetched pkg) can `provide { L }` (outer `std.Unsafe` if needed). Only same-pkg `main`/tests/needs-free exports can call it; share via plain `fn`.

- `[T]`/`mut [T]`: `(ptr, size_t)`; `(NULL, 0)` empty, `(NULL, n>0)` traps; `mut` disjoint. No slice returns: `Ptr<u8>` + `mut u32`, or pack `u64`.
- Signal handlers: `@c_fn` with `signal_safe: true`.
- `NULL` for `CStr`, `Ptr`, `MutPtr` or struct traps on entry (wasm32 too). Nullable: `Option<Ptr<T>>` (`MutPtr`, `CStr` too). Native `staticlib`/`cdylib` (except `signal_safe`) return 0 on trap; check `blood_last_trap_code()` at once on same thread (0 = ok).
- State between calls: no mutable globals. Pass caller-owned `mut s: S` (flat `@repr(C)`) or `mut [u8]`, or store owned `std.Storable` state in `std.hot` behind an opaque `u64` handle (no `std.Unsafe`): `try_box_new` (thread-pinned) / `try_box_new_shared` (`std.Portable`, cross-thread exclusive) -> `Result<u64, T>`; use `try_with_box`/`try_with_box_mut`, or `try_box_take`/`try_box_put` when calling services (`try_box_claim` splits `Busy`/`Invalid`); free with `try_box_drop` (`try_box_into_inner` for `linear` `T`).

## `abi.C`, `bind.Pack`

ABI shapes: `@repr(C)` structs/unions, `@repr(C, uN|iN)` payload enums. Union fields share offset 0: writing with inaccessible `priv` fields/variants needs `std.Unsafe`.

```blood
@repr(C) @derive(abi.C, Copy)
pub struct Quad {
    rect: simd<f32, 4>
    color: u32
}
```

- `abi.C.c_decl(Option<Quad>.None)` -> C11; `abi.c_header("TYPES_H", [d1, d2])` joins.
- `@derive(abi.C)` on non-generic `fn`/`extern service` -> `C_for_<name>() -> str` (`@export` name).
- `@derive(bind.Pack)`: `v.pack(mut out)`, `bind.reader(b)?`, `bind.Pack.unpack(b, mut r)?`, `bind.finished(b, r)?`.

## Builds (`blood build`)

- `PKG --emit cdylib --emit-header out.h -o libfoo.so`: shared lib, hidden runtime.
- `PKG --emit staticlib --target ios-arm64 -o libfoo.a`: Apple arm64 per slice, Linux x86-64/arm64 (glibc/musl; not Android).
- `app.tick --dev --emit dylib --state-type app.State -o tick.dylib`: hot-reload for `--export-rt` host.
- Apple: `ios`/`tvos`/`visionos`/`watchos` + `-arm64`/`-sim-arm64`, `maccatalyst-arm64`. SDKs: `BLOOD_IOS_SDK`, `BLOOD_XROS_SIMULATOR_SDK`, etc.
- `--emit-header` roots `@export`s; declares `blood_thread_enter`/`leave`, `blood_last_trap_code`/`msg`, `blood_cdylib_last_trap`. `--rt-prefix NAME` renames; non-`blood` hides `staticlib` internals (unique to link 2+).

## WebAssembly

`blood build app.main --target wasm32-wasip1 -o app.wasm` (or `wasm32-unknown-unknown --emit cdylib`; `cdylib` auto-passes `--export-memory` to `wasm-ld`). 1 thread (`Tasks.width() == 1`; `PoolTasks` inline). WASI: `std.sys.Stdio` only. SIMD128 on (`BLOOD_CPU=-mno-simd128` off). `ld_flags`: `--allow-undefined`, `--export-memory`, `-L<dir>` (`-pthread`, `-Wl,-rpath,<dir>` native-only); else `BLOOD_WASM_LD`.

- Imports: `extern service` + `ffi.symbols`; `common: Link { ld_flags: ["--allow-undefined"] }` needs own pkg.
- Buffers: `[T]`/`mut [T]` or `Option<Ptr<T>>`/`MutPtr` + `CSize`. JS: `u32` signed (`x >>> 0`), `u64` `BigInt`; refresh views on `memory.grow`.
- Scratch: `e.blood_alloc(n, 16) >>> 0` (0 fails), `e.blood_free(p, n)`; call `__wasm_call_ctors()` once if exported.
- Host `bool`: pass `0`/`1` (`@export`/`@c_fn` & by-value unpadded 1-leaf record: bit 0; import/callback/`mut`: low byte != 0); narrow ints/enum tags cut to width.

See also: `blood guide std`, `blood map --sig 'abi.*'`.
