# Experimental eBPF for Blood

Build an instruction stream at runtime or lower a function from a linked Blood
BIR module. Both paths can produce little- or big-endian eBPF ELF objects and run them
in the in-process simulator. No kernel privileges are needed.

`ebpf.decode_insns` reports `ebpf.InvalidInsn` with a byte offset and reason
for an incomplete instruction stream. When decoding an ELF object, the loader
reports `ebpf.Error.MalformedElf` with the section name and byte offset.

## Specialize a program at load time

This Blood test assembles one program and changes its return value without
rebuilding the instruction stream. It uses the direct VM API.

```blood
namespace example

test "specialize a return value" {
    let b = ebpf.ProgramBuilder.new("action", "xdp")
    b.ld_const_u64(.R0, "action_code", 1u64)
    b.exit()
    let prog = b.build()?
    let obj = ebpf.Object {
        license: "GPL", programs: [move prog], maps: [], globals: [], btf: [],
    }
    let kernel = ebpf.VmKernel.new()
    let loader = ebpf.Loader.new()
    loader.set_global_u64("action_code", 2u64)
    let app = loader.load_object_vm(mut kernel, obj)?
    defer ebpf.Ebpf.close_vm(move app, mut kernel)
    let result = app.test_run_vm(mut kernel, "action", [], [])?
    assert result.r0 == 2u64
}
```

For a filter with state, see [the packet example](ebpf_tests.blood).
It derives field offsets and byte codecs from two `@repr(C)` structs,
specializes the blocked port, counts drops by source IP and drains events.
Its context contains synthetic metadata. Linux XDP supplies a different layout.

## Run a stateful UDP firewall

For live traffic, see the [persistent daemon and reload instructions](../../apps/bxdp/README.md).

The [XDP program](../../apps/bxdp/firewall.blood) applies a per-source
token bucket on one UDP destination port. The [demo](../../apps/bxdp/firewall_demo.blood)
loads the object once, updates its typed hash maps between packets, and
checks the verdict, counter and drop events after every packet.

From the repository root, with the branch compiler and CLI built below, run

```sh
mkdir -p target/bpf-example
target/blood-bpf build bxdp.firewall --target bpfel --bpf-section xdp -o target/bpf-example/firewall.bpf.o
target/bxdp firewall-demo target/bpf-example/firewall.bpf.o
target/bxdp firewall-demo target/bpf-example/firewall.bpf.o --global port=5353
```

The default backend runs synthetic frames in the VM. In a privileged Linux
guest, add `--kernel` before any `--global` arguments to use kernel maps,
the ring buffer and `BPF_PROG_TEST_RUN`. Neither mode attaches an interface.

The load-time global `port` defaults to 9000. The three policy maps use the source IPv4
address as a host-order `u32` key (192.0.2.1 is `0xc0000201`). To enable a
rule, seed `attempts` and `buckets` with zero before setting a positive `limits` entry.
A missing or zero limit passes traffic without counting. A positive limit
with no counter drops matching packets and reports count zero. The first
demo case deliberately exercises that configuration.

Every matching attempt increments the counter atomically, including drops.
The demo exhausts a two-packet burst, increases capacity to three without
resetting the bucket, then disables and resets the rule. Its packet sequence
assumes less than 500 ms between the first admission and the last drop.
The VM uses a fixed clock. The Linux backend uses real elapsed time.
A full ring can lose events without changing the verdict.
Each policy map holds up to 1,024 configured sources.

The demo also checks the [UDP flow tracker](flow.blood). The
`ebpf.net.UdpFlow` key is a 12-byte C-layout tuple in host order.
`key.observe(direction)` records an admitted request (`ebpf.net.Direction.Client`)
or a reverse packet (`.Server`) in the separate `udp_flows` LRU map. It returns
`ebpf.net.UdpTransition` (`.New`, `.Replied`, or `.Unchanged`, whose `.code()` values
are `1`, `2`, and `0`). The value stores the last monotonic
timestamp in nanoseconds with the low bit reserved for reply state.
Updates use a bounded compare-and-exchange loop. See the
[daemon guide](../../apps/bxdp/README.md#udp-connection-tracking) for
the idle timeout, directional limitations and event semantics.

`Buckets.consume(key, policy)` is a plain Blood function in [firewall.blood](../../apps/bxdp/firewall.blood)
built on `Buckets.try_get`, `Buckets.cas`, and `ebpf.ktime_ns()`. Use a
dedicated u64 value per bucket, initialized to zero. The low 32 bits of
the policy specify packets per second and the high 32 bits specify capacity
(zero selects one second of burst). A successful reservation returns one.
An absent key, invalid rate, empty bucket or exhausted retry budget returns
zero. Each successful compare-and-exchange advances the virtual finish time by
one rounded-up token interval from the later of now and the stored time,
never reserving more than the burst horizon beyond now.

The firewall passes VLAN, IPv6, fragmented IPv4,
non-UDP, truncated and length-inconsistent traffic and skips checksum
validation. Loading the ELF alone starts with empty maps and permits all
traffic. The demo's rules disappear when it exits.

## TC classifiers and TCP tracking

See [the two-hook TCP example](../../apps/bxdp/README.md#track-tcp-on-tc-ingress-and-egress)
for build, VM, kernel and live commands. The Linux API loads a parsed
classifier with `ebpf_linux.load_tc(obj, loader)`. Call `tc.attach` with
`.Ingress` or `.Egress` and keep each returned link descriptor open.
Close the links and then call `ebpf_linux.Tc.close(move tc)`.

The same typed headers and packet reads work in XDP and TC. For TC,
the compiler reads packet pointers from Linux `__sk_buff`. Direct reads
are limited to the linear region. Use `ebpf.tc_len()` for the full skb
length and `ebpf.tc_ctx(frame.len())` for a linear VM test packet.

## Read XDP packets

The [UDP example](../../apps/bxdp/packet.blood) reads Ethernet, IPv4 and
UDP headers. It drops unfragmented IPv4 UDP traffic to port 9000 with
consistent lengths, including packets with IPv4 options. It passes other
traffic, including VLAN frames and truncated packets. It does not validate
checksums or interpret option contents.

From the repository root, use the branch compiler and CLI built below.

```sh
mkdir -p target/bpf-example
target/blood-bpf build bxdp.udp_filter --target bpfel --bpf-section xdp -o target/bpf-example/udp.bpf.o
target/blood-bpf build bxdp.vlan_filter --target bpfel --bpf-section xdp -o target/bpf-example/vlan.bpf.o
target/bxdp packet-demo target/bpf-example/udp.bpf.o target/bpf-example/vlan.bpf.o
```

The demo runs the compiled ELF in the VM with all IPv4 header sizes,
malformed frames and every truncated prefix. It needs no privileges.
For a kernel check in a privileged Linux guest, run
`target/bxdp verify target/bpf-example/udp.bpf.o`. Neither command attaches
the filter to an interface.

Offsets are unsigned byte counts from the start of the Ethernet frame.
`ebpf.xdp_len()` returns the linear packet length. `ebpf.xdp_u8(offset)`,
`ebpf.xdp_be16(offset)` and `ebpf.xdp_be32(offset)` return `Option<u8>`,
`Option<u16>` and `Option<u32>` in host order, yielding `.None` when the read
passes the packet end or the first 65,535 bytes. The compiler restricts these
calls to XDP and TC classifiers, bounds the offset before pointer addition,
checks the end of the full read against `data_end`, and uses byte loads for
unaligned fields.

Direct host calls model an empty frame. To run generated code in the VM,
pass `ebpf.xdp_ctx(frame.len())` as the context and the same frame as the
packet to `test_run_vm`.

### Chain fixed headers

The [protocol library](protocol.blood) provides `ebpf.net.Ethernet`,
`Vlan`, `Ipv4`, `Ipv6`, `Tcp`, `Udp` and `Icmp`. Each type supports both
absolute reads and cursor reads. The same methods work on custom headers.

```blood
let cursor = ebpf.Cursor {}
let .Some(eth) = ebpf.net.Ethernet.take(mut cursor) else { return .Pass }
if eth.ether_type != 0x0800u16 { return .Pass }
let .Some(ip) = ebpf.net.Ipv4.take(mut cursor) else { return .Pass }
```

A cursor starts at byte zero unless initialized with an explicit `offset`.
A successful `take` returns `.Some(header)` and advances the cursor to the end
of the fixed header. Failure returns `.None` and leaves the cursor unchanged.
A successful read establishes byte availability only. Validate lengths, protocol
identifiers and fragmentation before interpreting the next header. For example,
IPv4 IHL and TCP data offset include options in units of four bytes.

The second example, `bxdp.vlan_filter`, matches one 802.1Q tag followed by
IPv6 and either TCP destination port 9000 or an ICMPv6 echo request.
It passes stacked tags and IPv6 extension headers. The shared `Icmp`
reader covers the first eight bytes, with a type-specific final word.


### Derive a typed reader

Declare fixed fields in wire order. Blood computes the packed size at
compile time and converts network-order fields to host integers. The
ordinary in-memory layout of the decoded struct can include padding and
field reordering.

```blood
@derive(Copy, ebpf.Header)
pub struct Udp {
    pub source: u16
    pub destination: u16
    pub length: u16
    pub checksum: u16
}
```

Use `Udp.read(offset)` at the transport header offset in a real frame.
It returns `Option<Udp>` with the declared fields decoded in host byte order.
A single range check covers the header before any packet bytes are read;
truncated frames and host calls return `.None`.

The derive accepts nonempty structs of plain, required `u8`, `u16`, `u32`, and
fixed `[u8; N]` byte array fields (`1 <= N <= 512`, such as `Ethernet`'s `[u8; 6]`
MAC addresses). The backend supports `xdp` and `tc` sections and the same 65,535-byte
range as scalar reads. The decoded values and other locals must fit the BPF stack.
Variable-length options, protocol lengths and checksums remain the caller's
responsibility. The UDP example uses `cursor.offset` after `Ethernet.take` and
IPv4 IHL to locate the transport header.

## Compile Blood code

With a compiler built from this branch, put this function in a Blood package.

```blood
namespace app
pub fn filter() -> u32 { 2u32 }
```

From that package directory, run

```sh
blood build app.filter --target bpfel --bpf-section xdp -o filter.bpf.o
readelf -h -S -s filter.bpf.o
```

Use `--target bpfeb` for big-endian BPF targets.
The entry returns XDP_PASS. Use a qualified function name as with other
Blood builds. The default section is `socket` and the default output is
`filter.bpf.o` for this entry. Set `--bpf-license TEXT` to supply the ELF
license string. It defaults to empty. Use `--json` for a machine-readable
build report. The CLI accepts zero parameters or a single `u64` context
and a `u32`, `i32`, `u64`, `i64`, or (on `xdp` sections) `ebpf.XdpAction` return
value (for TCX, return `u32` via `ebpf.TcxAction.code()`). It emits one program.
Use the library for explicit helper bindings.

[The source test](../../compiler/check/ebpf_tests.blood) uses the compiler's
in-memory test workspace to parse, check and link a Blood function. It passes
the module and entry ID to `compiler.lower_bpf_elf`, then compares the eBPF
result with the Blood evaluator. For raw instructions, initialize `let used = compiler.BpfResources.new()` and call
`compiler.lower_bpf_fn(m, m.entry, cfg, mut used)?`. The returned program
uses the map definitions in `used.maps` and defaults in `used.globals`.
Use `compiler.BpfResources.new(.Big)` when lowering raw instructions for big-endian
execution, or pass `ebpf.Endian.Big` as the final argument to `compiler.lower_bpf_elf`.
Both library functions require linked BIR.
When assembling raw programs with `ObjectBuilder`, call
`used.emit_core(mut object)?` once after adding all programs to include
their CO-RE sections. `lower_bpf_elf` does this automatically.

The backend supports a subset of BIR with a 512-byte stack budget. Block-local
temporaries share stack space across basic blocks, narrow unsigned registers
pack to their width, and single-definition scalar literals rematerialize without
a stack slot. Checked arithmetic traps return the configured `trap_return` value
(zero by default). Signed division, signed remainder and checked i64
multiplication are refused.

## Declare maps, globals and events in Blood

[The pass-only XDP example](../../apps/bxdp/example.blood) uses three
derivers from `ebpf`. Blood checks each declaration at compile time and
generates typed accessors. The backend emits metadata and relocations for
resources used by the entry function. Matching declarations share a symbol.
Conflicting definitions, duplicate program names and embedded NULs are errors.

```blood
@derive(Copy, ebpf.KernelMap)
@ebpf.KernelMap(name: "counts", kind: .Array, entries: 1)
pub struct Counts { pub key: u32, pub value: u64 }

@derive(Copy, ebpf.Global)
pub struct Tag { pub tag: u64 = 7u64 }

@repr(C)
@derive(Copy, Eq, ebpf.Struct, ebpf.Ring)
@ebpf.Ring(name: "events", bytes: 65536)
pub struct PacketEvent { pub tag: u64, pub count: u64 }

pub fn sample_filter() -> u32 {
    let count = Counts.add(0u32, 1u64)
    let _ = PacketEvent.emit(PacketEvent { tag: Tag.get(), count })
    2u32
}
```

- `KernelMap` supports `.Array`, `.Hash`, and `.LruHash` maps with `u64` or
  `@repr(C)` `Copy` struct values (`u32` keys for arrays; `u32`, `u64`, or
  `@repr(C)` struct keys for hash and LRU hash maps, with struct padding zeroed
  before kernel helper calls). For `u64` values, `get(key)` returns zero for a
  missing key; `try_get(key)` returns `Option<u64>`; `set(key, value)` upserts
  (`BPF_ANY`); `create(key, value)` inserts only when absent (`BPF_NOEXIST`);
  `delete(key)` removes an entry; `add(key, delta)` atomically increments an
  existing value; `cas(key, expected, desired)` atomically compare-exchanges an
  existing entry and returns `Option<u64>`. For `@repr(C)` `Copy` struct values,
  `try_get(key)` returns `Option<V>`, and `set(key, value)`, `create(key, value)`,
  and `delete(key)` are available (`get`/`add`/`cas` require `u64` values).
  Each map also derives `T.spec() -> MapDef` and `T.map_ref() -> MapRef<K, V>`
  for typed userspace access. Ordinary Blood helper functions called from the
  entry point — including internal fallible helpers using `Copy` error types
  with `fails { E }`, `?`, and `try { ... } catch { ... }` (entry functions
  themselves must be infallible) — are lowered automatically during BPF
  compilation, and BPF-side services (`ebpf.Packet`, `ebpf.TcSkb`, `ebpf.Clock`,
  `ebpf.Task`, `ebpf.ProbeRead`) compose under `provide { ebpf.XdpBpf | TcBpf | TracingBpf }`
  with zero-overhead compile-time devirtualization (and pure host test layers
  such as `Packet.Bytes` and `Clock.Fixed`).
- `Global` uses one `u64` field with a literal default. Its field name
  is the symbol passed to `--global`. Host calls to `Tag.get()` return
  the default. Use map and event accessors only in BPF code.
- `Ring` accepts a nonempty `@repr(C)` struct of `bool`, integer scalars, or
  `[u8; N]` fields (including mixed-width fields, with struct padding zeroed
  before `bpf_ringbuf_output`) within the 512-byte stack budget. Use a
  power-of-two ring capacity in bytes divisible by the kernel page size.
  Deriving `ebpf.Struct` on the same record supplies the userspace codec. Both
  `emit` and `set` return the raw helper status as `u64` (zero on success). The
  example passes packets even if the ring fills and the kernel drops an event.

Build from the repository root with Clang and Linux UAPI headers with TCX definitions installed.
Run the last command in a disposable Linux guest with BPF privileges.

```sh
mkdir -p target/bpf-example
blood build --dev blood.drive.main -o target/blood-bpf
blood build --dev bxdp.main -o target/bxdp
target/blood-bpf build bxdp.sample_filter --target bpfel --bpf-section xdp --bpf-license MIT -o target/bpf-example/sample.bpf.o
sudo target/bxdp demo target/bpf-example/sample.bpf.o --global tag=123
```

The object form of `demo` expects the example's `counts` and `events` maps.
It seeds key zero with 40 and checks that two test runs return XDP_PASS
and produce events with tag 123 and counts 41 and 42. It skips the extra
userspace hash check from the built-in demo.

## Run the examples

From the repository root with Blood on PATH, run

```sh
blood test --engine vm pkg/ebpf/ compiler/asm/lower_bpf_tests.blood
blood test --engine native compiler/check/ebpf_tests.blood
```

The second command needs Clang for the host test binary. The eBPF emitter
itself uses Blood. The native tests still run eBPF in the simulator.

## Linux kernel loading and XDP

Build the Linux loader from the repository root with a Blood compiler,
Clang and Linux UAPI headers with TCX definitions installed.

```sh
blood build --dev bxdp.main -o target/bxdp
```

From the repository root, use an object compiled with `--bpf-section xdp`.
The following example assumes the object is named `filter.bpf.o`. Run in
a disposable Linux guest with permission to load BPF and administer its
network. Only use trusted objects. An attached program can drop traffic.

```sh
sudo ./target/bxdp verify filter.bpf.o
sudo ./target/bxdp test filter.bpf.o
sudo ./target/bxdp attach filter.bpf.o lo
```

- `verify` loads the program with `BPF_PROG_LOAD`, reports verifier output
  on failure, then closes the program descriptor on success.
- `test` uses `BPF_PROG_TEST_RUN` with a 64-byte zero-filled packet. Supply
  a raw Ethernet frame file as the last argument to use your own input.
  The example above returns `XDP_PASS (2)`. Neither command attaches a program.
- `attach` uses `BPF_LINK_CREATE` in generic mode. Add `--driver` to explicitly
  request native driver mode. There is no automatic mode fallback or replacement.
  Inspect the interface in another terminal with `ip -details link show lo`.
  Press Enter, close stdin or stop the process to release the link. Check
  the interface again to confirm detachment. This foreground command needs
  an open stdin to stay attached.

The [native package](../ebpf_linux/xdp.blood) provides both the unified
`ebpf_linux.Kernel.Linux` layer for `service ebpf.Kernel` (matching
`ebpf.Kernel.Vm` / `ebpf.Kernel.VmWith`) and direct `ebpf_linux.Xdp` /
`Tc` / `Tracing` linear handles (backed by the shared `ebpf_linux.Program`
container). Provide `ebpf_linux.Sys` (and `ebpf_linux.BtfSource.Sysfs` when
parsing CO-RE ELF objects via `ebpf_linux.parse_object` / `load_elf`; no
`std.os.Libc` required), close loaded handles with `defer ebpf_linux.Xdp.close(move prog)`
(or `defer ebpf.Ebpf.close(move app)` for `Loader.load_object`), and close
independent links with `defer ebpf_linux.Link.close(move link)` (or
`ebpf.Link.close(move link)`).

## Kernel maps, specialization and events

From the repository root, exercise all three features without attaching to a
network interface. The demo makes two kernel test runs against one loaded
program. It requires privileges to load XDP and create BPF maps.

```sh
sudo ./target/bxdp demo --global tag=123
```

Expected output

```text
XDP_PASS tag=123 count=41
XDP_PASS tag=123 count=42
```

[The demo](../../apps/bxdp/demo.blood) builds one ELF object at runtime.
It initializes an array counter to 40. Each run increments the counter
and emits a reflected `PacketEvent` record. Blood drains the events, writes
them into a hash map, reads them back and deletes the entry. The demo
also checks that a wrong-sized update fails and that a wrong-sized
ring read leaves the events available. Without the override the tag is 7.

Append `--global NAME=VALUE` to `verify`, `test`, `attach` or `demo`.
Repeat it for multiple symbols. Values are decimal unsigned 64-bit integers.
An unknown override fails. Each override replaces the corresponding
`ld_const_u64` immediates on a copy before verification. The ELF file
remains unchanged. For mutable state after loading, update a map.

Use `ebpf_linux.load_object(obj, loader)` or
`ebpf_linux.load_elf(bytes, loader)` (under `provide { ebpf_linux.Sys, ebpf_linux.BtfSource.Sysfs }`)
with an `ebpf.Loader` configured via `set_global_u64` (or `ebpf.Loader.load_object`
under `provide { ebpf_linux.Kernel.Linux }`). Each load owns a fresh set of
descriptors. Close the linear XDP handle with `defer ebpf_linux.Xdp.close(move prog)`
(or close a `Loader.load_object` handle with `defer ebpf.Ebpf.close(move app)`).
Map references held by an attached program live until the link is released.

- `prog.map_insert("counts", 0u32, 40u64)?` creates or updates a key.
  An optional fourth argument supplies Linux update flags.
- `prog.map_get<u32, u64>("counts", 0u32)?` returns an option.
  The loader checks byte widths before a syscall. Same-sized types must
  still agree on their layout. Use `@repr(C)` and `@derive(ebpf.Struct)`
  for shared records.
- `prog.map_remove("samples", 0u32)?` deletes a hash entry. Array slots
  are permanent and can be reset by writing a zero value.
- `prog.ringbuf_poll<PacketEvent>("events")?` reads up to 256 committed
  fixed-size records without blocking. Use one consumer per ring and
  poll again for more records. Ring mappings are held open until `close`.
  Ring size is specified in bytes and must be a power of two and a
  multiple of the kernel page size. Set key and value sizes to zero.

## Limits

Linux loads one XDP, TC, or tracing (`tracepoint`, `raw_tp`, `kprobe`,
`fentry`/`fexit`) entry program per Blood object, plus any linked BPF-to-BPF
subprograms (emitted automatically for `@inline(never)` or over-budget scalar
helpers, or linked from `.text` sections up to Linux's 8-frame limit).
Supported map kinds are hash, LRU hash, array and ring buffer. Declare maps
with `ObjectBuilder.add_map` and refer to them with `ProgramBuilder.ld_map_fd`.
Pair `add_global_u64` with `ld_const_u64` for patchable constants. Ordinary
Blood literals do not become patch slots automatically. The loader uses Blood's
legacy map records and immediate relocations. It does not implement arbitrary
external ELF loading or map-value relocations. Use trusted inputs.

## Relocate fields, types and enums with CO-RE

The [upstream fixture suite](../../apps/bxdp/README.md#compare-linux-co-re-fixtures-with-libbpf)
compares relocated operands with pinned libbpf results. Its optional
[guest runner](../../apps/bxdp/README.md#run-upstream-co-re-programs-in-a-linux-guest)
checks the upstream output buffers and verifier diagnostics.

Run the [Linux verifier controls](../../apps/bxdp/README.md#exercise-co-re-with-the-linux-verifier)
to test guarded and reachable missing loads against the running kernel.

Call `ebpf.parse_core_object(elf_bytes, target_btf)` with an ELF64 BPF
relocatable and raw target BTF of the same byte order. The reader accepts
both `bpfel` and `bpfeb`. For big-endian input it normalizes ELF metadata,
BTF, register nibbles and instruction operands for decoding, and uses
MSB-first bit offsets for field shifts. Use `CompiledProgram.to_bpfeb_bytes`
to serialize the relocated instructions in big-endian order. Build with
`--target bpfel` or `--target bpfeb`. The final argument to
`compiler.lower_bpf_elf` and `ObjectBuilder.build_elf` takes an `ebpf.Endian`
(`.Little` by default, or `.Big` for big-endian output). Supply little-endian
BTF and BTF.ext to the builder. It converts both sections for output. For a
standalone big-endian target BTF, use `BtfBuilder.finish(.Big)`.

The VM loader keeps byte order per program and map, so both kinds can
run in one `VmKernel`. For raw instructions set `VmConfig.endian` and
pass the same choice to `VmMap.new`. For big-endian contexts use
`xdp_ctx(length, .Big)` or `tc_ctx(length, .Big)`. Packet bytes remain in
wire order. Typed map and event operations convert scalar fields and
preserve fixed byte arrays. Raw keys and values use the target byte order.
The Linux XDP and TC loaders require the ELF byte order to match the
running kernel. When assembling locally, pass `ebpf_linux.native_endian()`
to `ObjectBuilder.build_elf`. The loader serializes instructions in native
order and converts typed map keys, values and ring records between the
little-endian Struct codec and kernel order. Byte arrays and padding stay
unchanged. Raw packet bytes retain their wire order. See the
[cross-architecture controls](../../apps/bxdp/README.md#run-the-controls-on-another-linux-architecture)
for the guest toolchain requirements.

The caller supplies the
target layout. The parser never reads the running kernel's BTF itself.
Portable `ebpf.parse_object` reports `MissingTargetBtf` when any relocation
needs a target. A local type ID alone needs only the object’s own BTF.

On Linux, `ebpf_linux.parse_object` reads `/sys/kernel/btf/vmlinux` through
`ebpf_linux.BtfSource` (provided in production by `provide { ebpf_linux.BtfSource.Sysfs }`
over `std.sys.Fs`) when the object needs CO-RE. `ebpf_linux.load_elf` uses this
path before creating maps or loading programs. Objects without CO-RE require
no BTF file. A missing or unreadable file raises `std.sys.IoError`. Empty
or invalid target BTF fails relocation. Use the portable parser with explicit
target bytes for offline testing or a different kernel.

When a root has no vmlinux candidates, the Linux loader scans split BTF
files in `/sys/kernel/btf`. It preserves vmlinux precedence, including when
a matching kernel type lacks the requested field. Each matching module
keeps its own type ID space above the base. A module unloaded during the
scan is skipped. Other read errors propagate. Multiple modules providing
the same missing root cause an ambiguity error. An absent root retains
normal CO-RE existence and poisoning behavior.

To select one loaded module explicitly, call `ebpf_linux.module_btf("bridge")`
and pass the returned bytes to `ebpf.parse_core_object`.
This reads vmlinux and the
named module from the same sysfs tree. For saved snapshots, use
`ebpf.join_split_btf(base, split)` with the matching vmlinux and one raw
split BTF section. The join preserves base-relative type IDs and string
offsets. The caller must pair the snapshots correctly. The explicit join shares
one candidate search across both tables, so conflicting matches can be
ambiguous. Detached `.BTF.base` data from on-disk kernel objects is
unsupported.

The parser reads [CO-RE records](https://docs.kernel.org/bpf/llvm_reloc.html)
from `.BTF.ext`. It follows up to 32 member and array steps (for example,
`0:1:0`), translating local indices into a sequence of names. It matches
the root by kind and name (ignoring a `___flavor` suffix), matches members
by name, follows typedefs, qualifiers and type tags, and sums offsets
within enclosing records. Anonymous structs and unions promote their named
members. A field can move into or out of these wrappers on either side.
Duplicate promoted names and cyclic anonymous paths fail relocation.

Each local root type ID has its own candidate list for the entire object.
Successful relocations narrow that list. An absent optional member leaves
the list intact. Multiple target definitions can agree on the same field
location and result. Conflicting locations, access widths or query results
fail relocation.

- `FIELD_BYTE_OFFSET` checks the local width and offset for ordinary
  `LDX`, `ST` and `STX` memory instructions, then patches the signed 16-bit
  offset. Unsigned integer and pointer accesses can change width. Target
  pointer width follows the kernel BTF definition of C `long`, defaulting
  to eight bytes when no such integer is present. Bitfield loads can also
  change width. Unsafe signed resizing and bitfield stores are poisoned.
- Field offsets and sizes can also patch immediate ALU32, ALU64 and
  LD_IMM64 operands. Immediate offsets can exceed the 16-bit memory range.
  Register operands, invalid shifts and zero divisors are rejected.
- `FIELD_EXISTS` replaces an immediate move of one with zero when the root
  or a member is missing. It keeps one for a matching path.

When a target field is missing, the loader replaces each dependent load,
size, signedness or shift instruction with a call to invalid helper
`0x0bad2310`. This is the libbpf convention for poisoning a relocation.
The existence query returns zero, so a guard can skip the call. Linux must
be able to prove the call unreachable during verification. Blood’s VM
raises `VmFault` at the instruction if execution reaches it.

Ambiguous paths, malformed local instructions, broken type references,
out-of-range memory offsets and bitfields that exceed one aligned 64-bit load
still fail relocation. The input ELF stays unchanged.

### Query types and enumerators

```blood
@repr(C)
@derive(Copy)
pub struct SamplePart { pub tag: u16, pub value: u32 }

@repr(C)
@derive(Copy, ebpf.CoreType)
@ebpf.CoreType(name: "Event")
pub struct EventView {
    pub part: SamplePart
    pub id: i32
    pub flag: u32
}

@derive(Copy, ebpf.CoreEnum)
@ebpf.CoreEnum(name: "State", variant: "On")
pub enum StateView { Off, On }
```

The BPF backend emits one local definition per distinct projection and
loads each answer as a relocatable `u64`. See `bxdp.core_types` for a
buildable example. A `CoreType` projection accepts nested `@repr(C)`
records, integer fields and fixed unsigned integer arrays. Each child uses
its Blood type name as its BTF name. Only the root needs the derive.

- `EventView.local_id()` and `EventView.target_id()` return BTF IDs in
  the object and target respectively. IDs are specific to each BTF blob.
- `EventView.type_exists()` checks for a compatible named record.
  `EventView.type_size()` returns its target size in bytes. Missing types
  yield zero for both queries and for the target ID.
- `EventView.matches()` requires every projected member to match by name
  and type. The target can move members, reorder them or add others.
  A changed integer width, signedness or array length breaks the match.
  For external BTF the matcher also follows nested records, unions,
  pointers and function prototypes. Record pointers compare the pointee
  name and kind without expanding recursive records.
- `StateView.variant_exists()` and `StateView.variant_value()` select
  `On` by name. The local projection uses zero-based declaration order.
  Target ENUM and ENUM64 values may differ in order, width and value.
  Signed results use two’s-complement bits. A missing variant gives zero
  for existence. Guard `variant_value()` with `variant_exists()` to skip
  a missing value. The loader poisons both slots of a missing LD_IMM64
  value. Conflicting answers across matching flavors fail relocation.

External objects can use immediate ALU32, ALU64 or LD_IMM64 queries.
The loader rejects values that do not fit the original instruction.


### Generate CO-RE records from Blood

Select a field using a direct name or a dotted member path.
Each enclosing struct must use `@repr(C)`. The attribute names the target BTF root.
The [sample](../../apps/bxdp/core.blood) uses a synthetic VM context.

```blood
@repr(C)
@derive(Copy, ebpf.CoreField)
@ebpf.CoreField(name: "Sample", field: "part.value")
pub struct SampleValue {
    pub tag: u8
    pub part: SamplePart
}

@repr(C)
@derive(Copy)
pub struct SamplePart {
    pub tag: u16
    pub value: u32
}

pub fn core_sample(context: u64) -> u64 {
    SampleValue.read(context) + SampleValue.byte_size() + SampleValue.exists()
}
```

Build it with a compiler from this branch.

```sh
blood build bxdp.core_sample --target bpfel --bpf-section socket -o target/core_sample.bpf.o
```

The compiler computes the local offset (4 + 4 = 8 here) including padding. It emits
a local BTF struct containing the referenced members and relocation records
for each accessor call. All three methods return `u64`. The load uses
the supplied context as its base. Only call `read` on the BPF target.
The queries return the local width and one on host builds.

Use `parse_core_object` with a target BTF defining `Sample.part.value` and
run the result in the VM with a matching context. A target offset of 16
and a value of 42 give 47 (42 + 4 + 1). To handle a missing field, check
existence before accessing the field or its size.

```blood
pub fn optional_sample(context: u64) -> u64 {
    if SampleValue.exists() == 0u64 { return 0u64 }
    SampleValue.read(context)
}
```

### Pointers, arrays and bitfields

[The indirect VM sample](../../apps/bxdp/core.blood) reads a nullable
pointer, then reads an array element and a bitfield from its pointee.
Build it with the same compiler.

```sh
blood build bxdp.core_indirect --target bpfel --bpf-section socket -o target/indirect.bpf.o
```

- `@ebpf.CoreField(name: "Outer", field: "ptr", pointer: true)` describes
  a pointer stored in a `u64` slot. Check the returned address for zero
  before passing it to another accessor. Each pointer hop has its own load
  and relocation. The caller selects the pointee's BTF root. Blood emits
  a local pointer to void and does not verify the pointee's identity.
  Kernel programs still need a pointer the verifier permits them to read.
- `@ebpf.CoreField(name: "Inner", field: "values", index: 2)` selects the
  third element of a fixed unsigned integer array such as `[u32; 4]`.
  The index must fit the local array. An index outside the target array
  makes an existence query return zero and poisons a load or size query.
  The reader also scales a nonzero root index by the target struct size.
- `@ebpf.CoreField(name: "Inner", field: "flag", bit_offset: 4, bit_size: 3)`
  projects three bits starting at bit four of an unsigned storage unit,
  counting from the least significant bit. `byte_size()` returns the
  storage width. The compiler emits `FIELD_BYTE_OFFSET`, `FIELD_LSHIFT_U64`
  and `FIELD_RSHIFT_U64` so the bit position and width can change together.
  The reader also supports `FIELD_SIGNED` queries in external objects.

### Runtime indices and flexible tails

Omit `index` on a fixed array to generate `read(context, index)`. Both
arguments are `u64`. The compiler divides the relocated array byte size by
the relocated element width, checks the index against that count, then
multiplies the index by the target width. Flexible tails also relocate
the multiplier. Rebuild older objects that used fixed shifts before using
them with targets whose element widths differ.

For a C flexible array member, declare the last field of a top-level
projection as an array and set `flexible: true`.

```blood
@repr(C)
@derive(Copy, ebpf.CoreField)
@ebpf.CoreField(name: "Variable", field: "tail", flexible: true)
pub struct VariableTail {
    pub header: u32
    pub tail: [u16; 8]
}
```

`VariableTail.read(context, index, count)` takes an **element count**.
BTF encodes the tail with zero elements and supplies no runtime length.
The caller must supply a count validated against the accessible memory.
The declared length (8 here) caps the read even if the count is larger.
Both indexed forms return zero for an out-of-range index. Zero can also
be a stored value. `byte_size()` describes one element and `exists()`
checks the field layout. Neither proves that a runtime index is valid.

### Signed and spanning bitfields

Use a signed integer member to request sign extension. The result is
still a `u64` containing the two's-complement bits. For example, the
[delta sample](../../apps/bxdp/core.blood) selects nine bits starting
at bit 28 of an `i32` and includes another four bytes for the continuation.

```blood
@repr(C)
@derive(Copy, ebpf.CoreField)
@ebpf.CoreField(name: "Measurement", field: "delta", bit_offset: 28, bit_size: 9)
pub struct Delta { pub delta: i32, pub continuation: u32 }
```

Blood widens the load until one naturally aligned word covers the field.
Relocation can change the load width, offset and shifts. Both layouts must
fit within their enclosing structs and a single aligned load of at most
eight bytes. A signedness change fails relocation. The projection describes
BTF access and does not change the native Blood struct representation.

## Benchmark the VM, loader and policy reconciliation

Run from the repository root. All inputs are built in memory. The suite needs
no kernel privileges, network interface, external ELF files or kernel BTF.

```sh
blood bench --samples 15 --save target/ebpf-baseline.jsonl pkg/ebpf/bench_tests.blood apps/bxdp/bench_tests.blood
blood bench --samples 15 --compare target/ebpf-baseline.jsonl pkg/ebpf/bench_tests.blood apps/bxdp/bench_tests.blood
```

Use the first command before a change and the second after it, on the same
idle host with the same toolchain. Keep the baseline local. On a hybrid CPU,
pin both runs to the same core type if hardware counters are inconsistent.
For a quick check of one family, run `blood bench -k ebpf_vm pkg/ebpf/bench_tests.blood`.
For a correctness check without timing thresholds, run
`blood test pkg/ebpf/bench_tests.blood apps/bxdp/bench_tests.blood`.

| Case | One timed iteration |
| --- | --- |
| `elf_parse` | Parse the port filter ELF with two maps, a global and BTF. |
| `elf_load_close` | Parse that ELF, override the port, relocate, load and close the program and maps in a reused VM. |
| `core_field` | Parse the ELF and target BTF and relocate one field from byte 4 to byte 8. |
| `vm_pass` | Run the loaded filter by descriptor on one allowed packet metadata record. |
| `vm_drop_poll` | Run the blocked path with an existing counter and drain and decode one ring event. |
| `hash_lookup_256`, `hash_lookup_view_256`, `hash_update_256` | Copy, borrow, or overwrite one existing VM hash entry, cycling through 256 four-byte keys with eight-byte values. |
| `lru_evict_256`, `lru_evict_4096` | Insert a missing two-byte key at full capacity, cycling through one more key than the map holds to force an eviction every time. |
| `reconcile_swap_64`, `reconcile_swap_1024` | Exchange one address at full capacity and republish every limit. |
| `reconcile_replace_1024` | Alternate between two disjoint full policies of 1,024 addresses each. |

Fixture construction happens before timing. Reconciliation includes the
simulator's operation log and clears it on each iteration. It excludes file
I/O and policy parsing. Compare median time, allocations, heap bytes and buffer
copies per iteration. Divide one billion by nanoseconds per iteration for
operations per second. Byte throughput uses the input size, including both
ELF and BTF for CO-RE and only the metadata record for VM execution.
