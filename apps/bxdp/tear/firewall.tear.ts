import path from "node:path";
import { assert, choice, expect, host, test, type Choice } from "@anomaly/tear/mbt";

const REPO = path.resolve(import.meta.dir, "../../..");
const BXDP = `${REPO}/target/bxdp`;
const FW_OBJ = `${REPO}/target/bpf-tear/firewall.bpf.o`;

type Act =
  | { op: "rule"; oct: number; rate: number; burst: number }
  | { op: "delRule"; oct: number }
  | { op: "reset"; oct: number }
  | { op: "advance"; dtMs: number }
  | { op: "udp"; oct: number; cport: number; dport: number; reply: boolean; opts: boolean; frag: boolean };

type WireAct = Exclude<Act, { op: "advance" }> | { op: "time"; nowNs: string };

type Reply =
  | { kind: "ack"; ok: boolean }
  | { kind: "time"; ok: boolean; now: string }
  | { kind: "udp"; action: number; count: number | null; drops: number; flow: number; flowCount: number };

interface PendingExpect {
  wantAction: number;
  wantCount: number | null;
  wantDrops: number;
  wantFlow: number;
}

interface State {
  nowNs: string;
  rules: Record<string, { rate: number; burst: number; attempts: number; finishNs: string }>;
  flows: Record<string, { seenNs: string; replied: boolean }>;
  pending: PendingExpect | null;
  hitAdmitted: boolean;
  hitDropped: boolean;
  hitReplied: boolean;
  hitRepliedOpts: boolean;
  hitRefilled: boolean;
  hitIdleReopen: boolean;
}

class SimProc {
  private proc: ReturnType<typeof Bun.spawn>;
  private reader: ReadableStreamDefaultReader<Uint8Array>;
  private buf = "";
  private dec = new TextDecoder();
  public bug: string | null;

  constructor(objPath: string, bug: string | null) {
    this.bug = bug;
    this.proc = Bun.spawn([BXDP, "sim-firewall", objPath], {
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });
    this.reader = (this.proc.stdout as ReadableStream<Uint8Array>).getReader();
  }

  async sendLine(line: string): Promise<any> {
    const stdin = this.proc.stdin as { write(s: string): void; flush(): void };
    stdin.write(line + "\n");
    stdin.flush();
    while (true) {
      const nl = this.buf.indexOf("\n");
      if (nl >= 0) {
        const out = this.buf.slice(0, nl);
        this.buf = this.buf.slice(nl + 1);
        return JSON.parse(out);
      }
      const { value, done } = await this.reader.read();
      if (done) throw new Error("sim-firewall exited unexpectedly");
      this.buf += this.dec.decode(value, { stream: true });
    }
  }

  async close(): Promise<void> {
    try {
      const stdin = this.proc.stdin as { write(s: string): void; end(): void };
      stdin.write("quit\n");
      stdin.end();
    } catch {}
    await this.proc.exited;
  }
}

const fwWire = host<SimProc, WireAct, Reply, { ok: boolean }>({
  open: (ctx) => new SimProc(FW_OBJ, ctx.bug ?? null),
  async act(app, a) {
    if (a.op === "time") {
      const r = await app.sendLine(`time ${a.nowNs}`);
      return { kind: "time", ok: r?.ok === true, now: String(r?.now ?? "") };
    }
    if (a.op === "rule") {
      const b = app.bug === "stale-burst-cap" && a.burst === 2 ? 1 : a.burst;
      const r = await app.sendLine(`rule ${a.oct} ${a.rate} ${b}`);
      return { kind: "ack", ok: r?.ok === true };
    }
    if (a.op === "delRule") {
      const r = await app.sendLine(`delrule ${a.oct}`);
      return { kind: "ack", ok: r?.ok === true };
    }
    if (a.op === "reset") {
      const r = await app.sendLine(`reset ${a.oct}`);
      return { kind: "ack", ok: r?.ok === true };
    }
    const r = await app.sendLine(
      `udp ${a.oct} ${a.cport} ${a.dport} ${a.reply ? 1 : 0} ${a.opts ? 1 : 0} ${a.frag ? 1 : 0}`,
    );
    return { kind: "udp", action: r.action, count: r.count, drops: r.drops, flow: r.flow, flowCount: r.flowCount };
  },
  observe: () => ({ ok: true }),
  close: (app) => app.close(),
});

export default test<Act, State, { fw: typeof fwWire }>({
  id: "blood-ebpf-firewall",
  maxSteps: 18,
  hosts: { fw: fwWire },
  bug: "stale-burst-cap",
  cover: {
    admitted: 30,
    dropped: 15,
    replied: 10,
    replied_opts: 5,
    refilled: 10,
    idle_reopen: 5,
  },
  state: () => ({
    nowNs: "1000000000",
    rules: {},
    flows: {},
    pending: null,
    hitAdmitted: false,
    hitDropped: false,
    hitReplied: false,
    hitRepliedOpts: false,
    hitRefilled: false,
    hitIdleReopen: false,
  }),
  choices(w): Choice<Act>[] {
    const out: Choice<Act>[] = [
      choice<Act>({ op: "rule", oct: 1, rate: 2, burst: 2 }, 3),
      choice<Act>({ op: "rule", oct: 1, rate: 2, burst: 3 }, 1),
      choice<Act>({ op: "rule", oct: 2, rate: 1, burst: 1 }, 2),
      choice<Act>({ op: "delRule", oct: 2 }, 1),
      choice<Act>({ op: "advance", dtMs: 500 }, 2),
      choice<Act>({ op: "advance", dtMs: 1500 }, 2),
      choice<Act>({ op: "advance", dtMs: 31000 }, 1),
      choice<Act>({ op: "udp", oct: 1, cport: 4000, dport: 9000, reply: false, opts: false, frag: false }, 6),
      choice<Act>({ op: "udp", oct: 1, cport: 4000, dport: 9000, reply: false, opts: true, frag: false }, 2),
      choice<Act>({ op: "udp", oct: 1, cport: 4000, dport: 9000, reply: false, opts: false, frag: true }, 1),
      choice<Act>({ op: "udp", oct: 1, cport: 4000, dport: 9000, reply: true, opts: false, frag: false }, 3),
      choice<Act>({ op: "udp", oct: 1, cport: 4000, dport: 9000, reply: true, opts: true, frag: false }, 2),
      choice<Act>({ op: "udp", oct: 1, cport: 4001, dport: 9000, reply: false, opts: false, frag: false }, 2),
      choice<Act>({ op: "udp", oct: 2, cport: 4000, dport: 9000, reply: false, opts: false, frag: false }, 3),
      choice<Act>({ op: "udp", oct: 3, cport: 4000, dport: 9000, reply: false, opts: false, frag: false }, 1),
      choice<Act>({ op: "udp", oct: 1, cport: 4000, dport: 9001, reply: false, opts: false, frag: false }, 1),
    ];
    if (w.state.rules["1"]) {
      out.push(choice<Act>({ op: "reset", oct: 1 }, 1));
    }
    return out;
  },
  act(w, a) {
    w.state.pending = null;
    if (a.op === "advance") {
      const next = BigInt(w.state.nowNs) + BigInt(a.dtMs) * 1_000_000n;
      w.state.nowNs = next.toString();
      w.hosts.fw.send({ op: "time", nowNs: w.state.nowNs });
      return;
    }
    if (a.op === "rule") {
      const k = String(a.oct);
      const prev = w.state.rules[k];
      w.state.rules[k] = {
        rate: a.rate,
        burst: a.burst,
        attempts: prev ? prev.attempts : 0,
        finishNs: prev ? prev.finishNs : "0",
      };
      w.hosts.fw.send(a);
      return;
    }
    if (a.op === "delRule") {
      delete w.state.rules[String(a.oct)];
      w.hosts.fw.send(a);
      return;
    }
    if (a.op === "reset") {
      const k = String(a.oct);
      if (w.state.rules[k]) {
        w.state.rules[k].attempts = 0;
        w.state.rules[k].finishNs = "0";
      }
      w.hosts.fw.send(a);
      return;
    }

    const k = String(a.oct);
    const fk = `${a.oct}:${a.cport}`;
    const now = BigInt(w.state.nowNs);
    let wantAction = 2; // XDP_PASS
    let wantDrops = 0;
    let wantFlow = 0;

    const validServiceUdp = !a.frag && a.dport === 9000;
    if (validServiceUdp) {
      if (a.reply) {
        const fl = w.state.flows[fk];
        if (fl) {
          const seen = BigInt(fl.seenNs);
          if (now - seen < 30_000_000_000n) {
            if (!fl.replied) {
              fl.replied = true;
              wantFlow = 2;
              w.state.hitReplied = true;
              if (a.opts) w.state.hitRepliedOpts = true;
            }
            fl.seenNs = (now & ~1n).toString();
          }
        }
      } else {
        const rule = w.state.rules[k];
        if (rule && rule.rate > 0) {
          rule.attempts += 1;
          const interval = 999_999_999n / BigInt(rule.rate) + 1n;
          const cap = BigInt(rule.burst === 0 ? rule.rate : rule.burst);
          const deadline = now + (cap - 1n) * interval;
          const finish = BigInt(rule.finishNs);
          if (finish > deadline) {
            wantAction = 1; // XDP_DROP
            wantDrops = 1;
            w.state.hitDropped = true;
          } else {
            if (finish > 0n && finish <= now) w.state.hitRefilled = true;
            const base = finish >= now ? finish : now;
            rule.finishNs = (base + interval).toString();
            w.state.hitAdmitted = true;
          }
        }
        if (wantAction === 2) {
          const fl = w.state.flows[fk];
          const ts = now & ~1n;
          if (!fl) {
            w.state.flows[fk] = { seenNs: ts.toString(), replied: false };
            wantFlow = 1;
          } else {
            const seen = BigInt(fl.seenNs);
            if (ts - seen >= 30_000_000_000n) {
              w.state.flows[fk] = { seenNs: ts.toString(), replied: false };
              wantFlow = 1;
              w.state.hitIdleReopen = true;
            } else {
              fl.seenNs = ts.toString();
            }
          }
        }
      }
    }
    const wantCount = w.state.rules[k] ? w.state.rules[k].attempts : null;
    w.state.pending = { wantAction, wantCount, wantDrops, wantFlow };
    w.hosts.fw.send(a);
  },
  reply(w, sent, raw) {
    const r = raw as Reply;
    if (sent.action.op === "time") {
      assert(r.kind === "time", "time-reply-kind");
      if (r.kind !== "time") return;
      expect(r.ok, "time-reply-ok").toEqual(true);
      expect(r.now, "time-reply-now").toEqual(sent.action.nowNs);
      return;
    }
    if (sent.action.op !== "udp") {
      assert(r.kind === "ack", "control-reply-kind");
      if (r.kind !== "ack") return;
      expect(r.ok, "control-reply-ok").toEqual(true);
      return;
    }
    const exp = w.state.pending;
    assert(exp !== null, "pending-expect-present");
    assert(r.kind === "udp", "udp-reply-kind");
    if (!exp || r.kind !== "udp") return;
    expect(r.action, "xdp-verdict").toEqual(exp.wantAction);
    expect(r.count, "attempts-counter").toEqual(exp.wantCount);
    expect(r.drops, "drop-ringbuf-count").toEqual(exp.wantDrops);
    expect(r.flow, "udp-flow-transition").toEqual(exp.wantFlow);
    expect(r.flowCount, "udp-flow-ringbuf-count").toEqual(exp.wantFlow === 0 ? 0 : 1);
    w.state.pending = null;
  },
  check(w) {
    if (w.state.hitAdmitted) w.collect("admitted");
    if (w.state.hitDropped) w.collect("dropped");
    if (w.state.hitReplied) w.collect("replied");
    if (w.state.hitRepliedOpts) w.collect("replied_opts");
    if (w.state.hitRefilled) w.collect("refilled");
    if (w.state.hitIdleReopen) w.collect("idle_reopen");
  },
});
