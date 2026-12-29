# Running the Blood XDP firewall

`bxdp serve` is a foreground Linux daemon. It owns one generic XDP link,
loads the Blood firewall ELF, watches a rules file and streams drop and UDP flow events
to stdout. The [firewall demo](../../pkg/ebpf/README.md#run-a-stateful-udp-firewall)
exercises the policy without attaching to a network interface.

## Build and run

From the repository root with the branch compiler and Linux headers installed,
build the CLI and the XDP object.

```sh
mkdir -p target/bpf-example
blood build --dev blood.drive.main -o target/blood-bpf
blood build --dev bxdp.main -o target/bxdp
target/blood-bpf build bxdp.firewall --target bpfel --bpf-section xdp -o target/bpf-example/firewall.bpf.o
```

Use a disposable Linux guest for a first run. The example uses loopback
and documentation addresses. It requires a mounted bpffs at /sys/fs/bpf
and procfs at /proc. Create a dedicated private directory on bpffs and
a regular rules file in a trusted directory. Use a separate directory
for every interface and policy.

```sh
sudo install -d -m 700 /sys/fs/bpf/bxdp-lo /etc/bxdp
sudo install -m 600 apps/bxdp/firewall.rules /etc/bxdp/lo.rules
sudo target/bxdp serve target/bpf-example/firewall.bpf.o lo \
  /sys/fs/bpf/bxdp-lo /etc/bxdp/lo.rules --global port=9000
```

The default UDP port is 9000. Changing the port requires a restart. An
existing XDP link is never replaced. Stop with Ctrl-C or SIGTERM. The
kernel closes the link and detaches the program when the process exits.
For unattended operation, use a supervisor such as systemd with the
same command, absolute paths and `Restart=on-failure`. Traffic is
unfiltered by this program during downtime.

## Change rules while running

Each line has a canonical dotted-decimal IPv4 address, packets per second
(1 through 1,000,000,000), and an optional burst capacity (1 through
4,294,967,295 packets). The default capacity equals the rate. For example,
`192.0.2.1 50 10` admits ten packets immediately from a full bucket and
replenishes one token every 20 ms. Blank lines and full-line comments starting
with # are ignored. Replace the whole file atomically on the same filesystem.

```sh
printf '192.0.2.1 50 10\n198.51.100.7 10\n' | sudo tee /etc/bxdp/lo.new >/dev/null
sudo mv /etc/bxdp/lo.new /etc/bxdp/lo.rules
```

Omit an address to remove its rule. To remove every rule, replace the
file with the single word `clear`. The daemon checks for changes about
every 250 ms. Missing, unreadable, empty, duplicate, malformed and oversized
policies are rejected before updating maps. Startup requires a valid
file. A rejected reload keeps the previous rules. Files must be regular
UTF-8 files up to 128 KiB with at most 1,024 unique addresses. Symlinks at the final path component are rejected. Map updates are per entry:
when old and new keys fit within the 1,024-entry map cap, the daemon seeds
missing `attempts` and `buckets` counters first, publishes all active `limits`
next, removes obsolete `limits` third, and removes obsolete counters last.
When old and new keys together exceed 1,024 entries (for example, replacing an
address in a full 1,024-rule policy), it first removes only the minimal
obsolete entries needed to make room (orphaned counters, then obsolete
`limits` before their counters) before seeding and publishing new entries. If
a kernel update fails mid-way, the daemon immediately attempts to roll back
the pinned maps to the previous policy while keeping the XDP link attached. If rollback succeeds, it logs a warning that the
previous policy remains active; if rollback also fails, it logs that policy
reconciliation is pending and retries reconciling the pinned maps on
subsequent reload ticks (including if the rules file later becomes
unreadable or malformed).

## State and telemetry

Each listed source has one token bucket shared across CPUs. XDP reads
the kernel monotonic clock on each matching packet. It consumes one token
when available and drops the packet otherwise. Idle time fills the bucket
up to its capacity. Unlisted traffic passes. The attempt count is cumulative
and includes drops. The daemon never resets counters on a timer.

`serve` sends stdout and stderr to separate writer threads through bounded
Linux socket queues. Policy reloads continue if either sink stalls. When a
queue fills, the daemon skips the rest of the current event batch or the
individual status message. About once per second it reports nonzero counts
on stderr as `bxdp: log queue skipped events=N messages=M`. Counts accumulate
until the report enters the stderr queue. They exclude events lost in the
kernel ring and queued lines lost on shutdown or a writer error. A broken
output stream requires a restart to restore logging. Use the attempts map
for packet counts. Log delivery is best effort.

The refill interval rounds up to whole nanoseconds. Rates near a billion
packets per second can therefore be appreciably lower than requested.
After four failed atomic updates under contention a packet drops.
The daemon preserves outstanding refill time on policy changes, so
lowering capacity can temporarily delay admissions. Removing a rule and
adding it again starts with a full bucket and zero attempts.

Rebuild the compiler, firewall object and CLI together when upgrading.
The daemon reuses compatible `limits`, `attempts`, `buckets`, `drops`,
`udp_flows` and `flow_events` pins. New buckets start full. The rules file is
authoritative on startup. Counters, refill timestamps and pending events
survive a daemon restart. Elapsed downtime counts toward refill.
The pin directory must belong to the daemon user with mode 0700. A
directory lock prevents another instance from consuming the same ring.
After stopping, remove those six pins to discard state. Pins do not
survive a reboot. Recreate the bpffs directory before starting at boot.

The example covers unfragmented IPv4 UDP on untagged Ethernet only. It
passes fragments, inconsistent lengths, VLAN, IPv6 and other protocols.
It skips checksum verification.

## UDP connection tracking

Every admitted request to the configured port, including a request from
an unlisted source, can open a flow. The key contains client and server
IPv4 addresses and both UDP ports. A first request and the first matching
reverse packet produce separate events.

```text
UDP NEW client=192.0.2.1:45000 server=192.0.2.10:9000
UDP REPLIED client=192.0.2.1:45000 server=192.0.2.10:9000
```

Only packets seen by this XDP ingress hook contribute. Outbound replies
from a local service normally bypass that hook. An absent REPLIED event
therefore says nothing definitive about delivery. When both ports equal
the service port, the destination takes precedence and the packet is
treated as a request.

A matching packet refreshes the entry. After 30 idle seconds it is
logically expired. Expiry is checked on access. The next request starts
a new flow, while a late or unsolicited reply cannot create a flow.
There is no expiry event. The kernel LRU map holds 4,096 entries and
can evict idle or active entries under pressure. State survives daemon
restarts on the same pins and idle time continues to elapse during downtime.

Tracking is observational. Every service request still goes through
the current policy. Drops never refresh the flow. Map pressure, races
or a full event ring can suppress observations without affecting verdicts.
This is UDP-specific and does not implement TCP or netfilter conntrack.

## Supervise with systemd

After testing the chosen interface and rules, install the built binary
at `/usr/local/sbin/bxdp` and the matching ELF at
`/etc/bxdp/firewall.bpf.o`, both owned by root. Keep the rules file
outside the build tree. This example unit uses loopback and assumes
bpffs is mounted by the host. Save it as
`/etc/systemd/system/bxdp.service` on the intended Linux host.

```ini
[Unit]
Description=Blood XDP UDP firewall on loopback
After=network.target
RequiresMountsFor=/sys/fs/bpf /etc/bxdp

[Service]
Type=simple
UMask=0077
ExecStartPre=/usr/bin/install -d -m 0700 /sys/fs/bpf/bxdp-lo
ExecStart=/usr/local/sbin/bxdp serve /etc/bxdp/firewall.bpf.o lo /sys/fs/bpf/bxdp-lo /etc/bxdp/lo.rules --global port=9000
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
```

Run `systemctl daemon-reload` and `systemctl enable --now bxdp.service`
as root to start it and enable startup at boot. Follow events with
`journalctl -fu bxdp.service`. Use `systemctl disable --now bxdp.service`
to stop and disable it. Rule edits need no systemd reload.

## Track TCP on TC ingress and egress

Build the two CLIs above with Linux headers that define TCX. From the
repository root, compile the [observer](tcp.blood) and run the VM demo
without privileges.

```sh
mkdir -p target/bpf-example
target/blood-bpf build bxdp.tcp_tracker --target bpfel --bpf-section tc -o target/bpf-example/tcp.bpf.o
target/bxdp tc-demo target/bpf-example/tcp.bpf.o --global port=8123
```

The demo checks the tuple, transition count and TCX_NEXT verdict on each
packet, including retransmissions, malformed headers and unsolicited replies.
Add `--kernel` before `--global` to run the same sequence with Linux
BPF_PROG_TEST_RUN. Both modes leave interfaces untouched.

For live observation use a Linux guest with TCX support, bpffs mounted
and permission to load BPF programs and manage links. Use one private
directory per interface and service. The default service port is 9000.

```sh
sudo mkdir -m 700 /sys/fs/bpf/blood-tcp-lo
sudo target/bxdp tc-serve target/bpf-example/tcp.bpf.o lo /sys/fs/bpf/blood-tcp-lo --global port=8123
```

Make a TCP connection to a listening service on 127.0.0.1 port 8123 in
the guest. The two hooks share one classifier, a 4096-entry LRU flow
map and a 64 KiB event ring. Ctrl-C releases both links. The maps stay
pinned across restarts. After stopping, remove the pins `tcp_flows` and
`tcp_events` from the directory to discard state and unread events.

For a single temporary link, use either command below. Press Enter to
detach. Separate invocations have separate maps. The generic `tc` section
works on either hook. Sections `tc/ingress` and `tc/egress` require the
matching hook.

```sh
sudo target/bxdp tc-attach target/bpf-example/tcp.bpf.o lo ingress
sudo target/bxdp tc-attach target/bpf-example/tcp.bpf.o lo egress
```

The tracker observes untagged, unfragmented IPv4 TCP with exactly one
endpoint on the service port. It always returns TCX_NEXT so subsequent
classifiers can run. A client SYN opens a tuple. The reverse SYN-ACK and
client ACK advance it to ESTABLISHED. The first FIN records which side
half-closed, the second side's FIN reports CLOSED, and RST reports RESET.
A fresh SYN can reuse a terminal tuple. Active state expires lazily after
120 idle seconds. The observer infers state from flags without checking
sequence numbers or checksums. Missing packets, LRU eviction, contention
and ring overflow can leave gaps. Use these events for diagnostics only.

## Differential checks

The `sim-firewall`, `sim-tcp` and `sim-reconcile` test drivers read UTF-8 commands
one line at a time (up to 1 MiB). Boolean fields accept only `0` and `1`.
In `sim-reconcile` reload replies, each `stateRules` and `limits` entry has
separate numeric `rate` and `burst` fields. The `attempts` and `buckets` maps
use decimal strings so JavaScript clients can read every u64 value exactly.

Run the compiler tests without kernel privileges. They generate 512 arithmetic
programs and 512 switches across signed and unsigned 8, 16, 32 and 64-bit
integers. Each seed selects the same program on every run.

```sh
blood test compiler/eval/ebpf_differential_tests.blood
```

After building the firewall, run the following in a disposable Linux guest
with permission to load XDP programs. It uses `BPF_PROG_TEST_RUN` without
attaching to an interface or pinning maps.

```sh
target/bxdp firewall-diff target/bpf-example/firewall.bpf.o
target/bxdp firewall-diff target/bpf-example/firewall.bpf.o --global port=8123
```

Each run sends 2,048 deterministic frames through the same ELF in the VM and
Linux. It compares verdicts, the tracked source's attempt counter and the
contents of both event rings after every packet. The tracked bucket starts
exhausted so differences in clock speed cannot change its verdict. This does
not exercise refill timing. To replay a failure, use the same port and run
from the start so the maps have the same history at the reported packet index.

## Exercise CO-RE with the Linux verifier

Build both controls once with the branch compiler. Copy the same CLI and
objects to each test guest. The guest needs kernel BTF at
`/sys/kernel/btf/vmlinux`, XDP test-run support and permission to load BPF.

```sh
blood build --dev blood.drive.main -o target/blood-bpf
blood build --dev bxdp.main -o target/bxdp
target/blood-bpf build bxdp.core_guarded --target bpfel --bpf-section xdp -o target/core_guarded.bpf.o
target/blood-bpf build bxdp.core_unguarded --target bpfel --bpf-section xdp -o target/core_unguarded.bpf.o
sudo target/bxdp core-demo target/core_guarded.bpf.o target/core_unguarded.bpf.o
```

The [controls](core/verifier.blood) use an intentionally missing member
of `xdp_md`. The command checks that both objects contain a poisoned
instruction after relocation. Linux must accept the guarded load and
return `XDP_PASS` (2) for a synthetic 64-byte frame on queue zero. The
program also narrows `rx_queue_index` from a local 64-bit field at offset
zero to its 32-bit kernel slot and relocates
`XDP_PASS` from local enum value zero.

The second program reaches the poisoned load. The command requires the
verifier diagnostic `invalid func unknown#195896080` and exits nonzero
on other errors, including missing privileges or a different diagnostic.
Use `bxdp verify` on the second object to see the full kernel log.
Neither control attaches to an interface or pins resources.

## Compare Linux CO-RE fixtures with libbpf

Run the [operand conformance suite](conformance/run.sh) from the repository
root. It builds the CLI with Blood and compiles unmodified
[Linux v6.12 selftest programs](https://github.com/torvalds/linux/tree/v6.12/tools/testing/selftests/bpf/progs)
for little-endian BPF. It needs no privileges or kernel BPF access.

```sh
apps/bxdp/conformance/run.sh
```

The runner needs Bash, curl, sha256sum, cc, Linux UAPI headers, Clang with
the BPF backend and libbpf headers. The reference toolchain was Clang
21.1.8 and libbpf 1.6.3 on x86-64 Linux. Set `CLANG` to override
`clang-21` and `LIBBPF_INCLUDE` to the directory containing `bpf/`.
To run offline, set `LINUX_PROGS` to an absolute path to the v6.12
`tools/testing/selftests/bpf/progs` directory. Both paths verify the
[source checksums](conformance/linux-v6.12.sha256) before compiling.

The 74 cases pair 16 programs with 69 target BTF objects. Both direct and
probed bitfield reads use the same five targets. Coverage includes flavors,
nesting, arrays, primitives, modifiers, pointer indexing, integers, existence,
sizes, type matching, IDs, enums and 64-bit enums. The upstream
[case table](https://github.com/torvalds/linux/blob/v6.12/tools/testing/selftests/bpf/prog_tests/core_reloc.c)
also includes one kernel and two module cases exercised by the guest runner.

For one pair, run `bxdp core-operands PROGRAM.o TARGET.o`. The command
accepts an ELF target or raw BTF and prints patched operands in the program's
CO-RE record order. It expects a single nonempty program and a single
CO-RE section group. A wide immediate prints as signed high and low words
separated by a colon. `P` denotes the invalid helper call used for a
poisoned access. A relocation error prints a diagnostic and exits 1.

The [reference results](conformance/expected.txt) were calculated separately
with libbpf 1.6.3 using its static library. For each program and target,
collect candidates with `bpf_core_add_cands` per local type ID, then call
`bpf_core_calc_relo_insn` and `bpf_core_patch_insn` in relocation order,
keeping the narrowed candidate lists. Record the operands, or `error`
for a rejected relocation. Compiler changes can reorder sites or renumber
BTF IDs. Recheck any changed expectations against libbpf before updating
them. The default run stops after the operand and rejection checks.

### Check cross-architecture BTF layouts

Run `CROSS_ABI=1 apps/bxdp/conformance/run.sh` with Clang's ARM, x86,
AArch64 and RISC-V backends and pahole (tested with 1.31, override with
`PAHOLE`). The runner compiles five upstream size and pointer fixtures
per target to native DWARF, converts them to detached BTF, and checks
the operands in the same little-endian BPF programs. ARMv7 and i386
use four-byte pointers. AArch64 and RISC-V64 use eight-byte pointers.
This option also compiles all 74 fixture pairs for `bpfeb`. The harness
uses the same reference operands for byte-order-independent queries.
It derives the MSB-first shift from the reference load size and bit range,
and accounts for the additional size relocation in big-endian probed
bitfield reads. These checks run offline. The cross-architecture guest mode below exercises both byte orders.

### Run upstream CO-RE programs in a Linux guest

Build a fresh directory for a disposable guest of the build machine's
architecture. This step also needs the libbpf library, libelf and zlib.
Set `LIBBPF_LIB` to an absolute archive path to link libbpf statically.
Offline builds need the upstream `prog_tests` and `bpf_testmod` directories
alongside `progs`. The [runtime manifest](conformance/runtime.sha256)
pins the additional sources.

```sh
RUNTIME_DIR="$PWD/target/core-guest" apps/bxdp/conformance/run.sh
ldd target/core-guest/test_progs
ldd target/core-guest/bxdp
```

Copy the directory and its runtime dependencies into a writable test VM.
Use a kernel with BTF, raw tracepoints and BPF tracing support. Mount
procfs and sysfs. For all 77 cases, load a matching Linux selftest
`bpf_testmod` built with split BTF in the guest, then run
`./guest.sh --require-module` as guest root from the copied directory.
Running `./guest.sh` without the module exercises 75 cases. The script
attaches temporary tracing programs and exits nonzero on failure.

Blood writes the relocated instructions into copies of the upstream ELFs
and clears the CO-RE record length. libbpf handles ordinary ELF relocations,
map creation, loading and attachment. The [adapter](conformance/test_progs.h)
runs Linux's original case table and byte comparisons. Five negative cases
end during relocation. Seventeen must reach the verifier and report the
poisoned helper. The remaining 55 cases (53 without the module) execute
and compare output. This covers the regular `test_core_reloc` table.

For the upstream `test_core_reloc_btfgen` table, set `BPFTOOL` to the
absolute path of a real bpftool executable when building the directory.
Use a fresh output directory and include the dependencies reported by
`ldd bpftool.real` in the guest. The guest needs a writable `/tmp`.
The [wrapper](conformance/minimal.sh) runs `bpftool gen min_core_btf`
on each original object and relocates that object against the reduced
BTF with Blood. The upstream runner uses the reduced type IDs for its
expected values. This second pass requires 52 output comparisons and
11 verifier rejections. Upstream excludes the three live targets and
11 cases marked as unsuitable for generation. Tested with bpftool 7.7.0.

For individual fixtures, `bxdp core-operands PROGRAM TARGET OUTPUT`
writes a relocated ELF as well as printing operands. Use
`bxdp core-module PROGRAM MODULE OUTPUT` for a module fixture with
one or more program sections. Use `--auto` in place of
`MODULE` for automatic sysfs discovery, as the guest runner does.
An explicit name selects the running kernel's vmlinux and that module.
The module program builds against a
[minimal local declaration](conformance/vmlinux.h) so its offsets must
be relocated against the guest. These output files are target-specific.

### Run the controls on another Linux architecture

Use a disposable guest with XDP test-run support, kernel BTF, bpftool
and a mounted bpffs. Save the guest's raw `/sys/kernel/btf/vmlinux`
on the build host. Use a compiler built from this checkout. For example,
with an ARM64 snapshot in `target/arm64.btf`, run from the repo root

```sh
blood build --dev blood.drive.main -o target/blood-bpf
BLOOD="$PWD/target/blood-bpf" apps/bxdp/conformance/run.sh --cross bpfel target/arm64.btf target/arm64-controls
```

For big-endian BPF targets use `bpfeb`, the matching BTF snapshot and a fresh
output directory. Copy the resulting directory to the corresponding guest.
Run `./guest.sh --cross` there as root. It checks that the BTF snapshot
still matches, then loads the original Blood object through libbpf and
a copy already relocated by Blood. Both must return XDP_PASS for the
synthetic 64-byte packet. A reachable poisoned load must produce the
expected verifier diagnostic. The script removes its temporary bpffs
pin on exit. It never attaches to an interface.

To include the upstream runtime cases, set `GUEST_CC` to a guest C
compiler executable with libbpf headers and libraries in its sysroot
(for example `aarch64-linux-gnu-gcc`). The normal Clang and libbpf header
requirements for the operand suite also apply on the host. Include the
guest dynamic loader and the libraries needed by `upstream/test_progs`.
With just `GUEST_CC`, run the 75 non-module cases on a guest without
`bpf_testmod`. The host relocates the kernel fixture against the snapshot.

To test the native loader, also set `GUEST_BXDP` to an executable built
from this checkout for the guest CPU (for example `--target linux-arm64`).
Preserve executable bits and symlinks when copying the directory. In the
guest, load a matching `bpf_testmod` with split BTF and run
`./guest.sh --cross --require-module`. The native loader checks XDP_PASS,
verifier rejection, typed maps and ring records. The guest also compares
its relocated guarded ELF byte for byte with the host result. With both
tools, it relocates the kernel fixture locally, discovers the module via
sysfs, runs 77 upstream runtime cases and generates minimal BTF for 63
cases using the guest's bpftool. Omit `--require-module` to allow 75
runtime cases when the module is absent. The guest must have writable
temporary storage and a writable suite directory.

## Tracing hooks (`tracepoint`, `raw_tp`, `kprobe`, `fentry`/`fexit`)

Compile `bxdp.trace_sample` for any supported Linux tracing section using
`--bpf-license GPL` (required for `bpf_probe_read_kernel` and tracing hooks)
and verify CO-RE `task_struct.tgid` relocation in the VM:

```sh
target/blood-bpf build bxdp.trace_sample --target bpfel --bpf-section tracepoint/sched/sched_process_fork --bpf-license GPL -o target/trace_tp.bpf.o
target/blood-bpf build bxdp.trace_sample --target bpfel --bpf-section kprobe/do_sys_openat2 --bpf-license GPL -o target/trace_kprobe.bpf.o
target/blood-bpf build bxdp.trace_sample --target bpfel --bpf-section fentry/do_unlinkat --bpf-license GPL -o target/trace_fentry.bpf.o
target/bxdp trace-demo target/trace_tp.bpf.o
sudo target/bxdp trace-attach target/trace_tp.bpf.o
```

## Run eBPF CI locally with `act`

The [eBPF CI workflow](../../.github/workflows/ebpf.yml) runs on standard
`ubuntu-24.04` GitHub Actions runners and locally via `nektos/act` without
requiring kernel BPF privileges:

```sh
act workflow_dispatch -W .github/workflows/ebpf.yml -P ubuntu-24.04=catthehacker/ubuntu:act-24.04
```

It fetches the pinned Linux seed compiler, stages a focused eBPF workspace,
runs `blood check` and all 100 eBPF/CO-RE/differential/`bxdp` tests, builds the
branch compiler and `bxdp`, compiles all example eBPF objects (`bpfel` and
`bpfeb`), executes the VM demos, and runs the 74-case upstream Linux v6.12
CO-RE operand conformance suite for both byte orders.

## Run one command under the LSM policy

On Linux with BPF LSM enabled, use the [LSM conformance build](conformance/lsm/README.md)
to produce `bee_lsm.o`. The caller needs BPF attach privileges and a writable cgroup v2 root.

```sh
bxdp lsm-run bee_lsm.o --mode observe --fs-rule subtree:deny:/private -- /bin/cat /private/example
```

The child joins a new scope before exec. Observe mode reports policy denials while
allowing the operation. Enforce mode is the default. Use `--exec-allow PATH` for a
subtree or `--exec-allow pin:PATH` for an inode pin. An empty network allowlist
with `--enforce-net` denies egress. Wire interface indices must be positive signed
32-bit integers.

Audit lines stream during execution. The runner checks for records between
child waits of up to 5 ms and drains again at exit. The 256 KiB ring holds
about 840 records including headers. Faster bursts can overflow it. The
HARNESS counts cover only records received for this scope.

The runner aborts its child group on SIGINT, SIGTERM or an audit write error.
It waits up to 250 ms for pipes, sockets and terminals to become writable.
A short socket send fails the run. Files use direct writes. After removing the
scope and detaching the hooks, the runner prints captured child output and
the HARNESS summary. It reports cleanup errors, including scopes still
populated by descendants.
