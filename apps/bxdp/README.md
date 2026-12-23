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
UTF-8 files up to 128 KiB with at most 1,024 unique addresses. Symlinks
at the final path component are rejected. Map updates are per entry.
A kernel update error terminates the daemon and can leave a partial set
of pins, which the next successful start reconciles from the rules file.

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
