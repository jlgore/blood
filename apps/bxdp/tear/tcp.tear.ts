import path from "node:path";
import { assert, choice, expect, host, test, type Choice } from "@anomaly/tear/mbt";

const REPO = path.resolve(import.meta.dir, "../../..");
const BXDP = `${REPO}/target/bxdp`;
const TCP_OBJ = `${REPO}/target/bpf-example/tcp.bpf.o`;

type Act = {
  op: "tcp";
  oct: number;
  cport: number;
  server: boolean;
  flags: number;
  bad: boolean;
};

type Reply = { action: number; eventCount: number; state: number };

interface State {
  flows: Record<string, number>;
  wantEmit: number | null;
  hitSyn: boolean;
  hitSynAck: boolean;
  hitEst: boolean;
  hitFin: boolean;
  hitClosed: boolean;
  hitReset: boolean;
}

class TcpSimProc {
  private proc: ReturnType<typeof Bun.spawn>;
  private reader: ReadableStreamDefaultReader<Uint8Array>;
  private buf = "";
  private dec = new TextDecoder();
  public bug: string | null;

  constructor(objPath: string, bug: string | null) {
    this.bug = bug;
    this.proc = Bun.spawn([BXDP, "sim-tcp", objPath], {
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });
    this.reader = (this.proc.stdout as ReadableStream<Uint8Array>).getReader();
  }

  async sendLine(line: string): Promise<Reply> {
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
      if (done) throw new Error("sim-tcp exited unexpectedly");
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

const tcpHost = host<TcpSimProc, Act, Reply, { ok: boolean }>({
  open: (ctx) => new TcpSimProc(TCP_OBJ, ctx.bug ?? null),
  async act(app, a) {
    const r = await app.sendLine(`tcp ${a.oct} ${a.cport} ${a.server ? 1 : 0} ${a.flags} ${a.bad ? 1 : 0}`);
    if (app.bug === "drop-rst-event" && r.state === 7) {
      return { action: r.action, eventCount: 0, state: 0 };
    }
    return r;
  },
  observe: () => ({ ok: true }),
  close: (app) => app.close(),
});

function refTcpStep(prior: number | undefined, server: boolean, rawFlags: number): { next: number | undefined; emit: number } {
  const control = (server ? 0x100 : 0) | (rawFlags & 0xff);
  const flags = control & 0x117;
  if (prior === undefined) {
    if (flags !== 2) return { next: undefined, emit: 0 };
    return { next: 1, emit: 1 };
  }
  if (prior >= 6) {
    if (flags !== 2) return { next: prior, emit: 0 };
    return { next: 1, emit: 1 };
  }
  if ((flags & 4) !== 0) {
    return { next: 7, emit: prior === 7 ? 0 : 7 };
  }
  const edge = (prior << 9) | flags;
  const table: Record<number, number> = {
    514: 1,
    786: 2,
    1298: 2,
    1040: 3,
    1552: 3,
    1808: 3,
    1553: 4,
    1809: 5,
    2065: 4,
    2064: 4,
    2320: 4,
    2321: 6,
    2833: 5,
    2576: 5,
    2832: 5,
    2577: 6,
  };
  const next = table[edge];
  if (next === undefined) return { next: prior, emit: 0 };
  return { next, emit: next === prior ? 0 : next };
}

export default test<Act, State, { tcp: typeof tcpHost }>({
  id: "blood-ebpf-tcp-tracker",
  maxSteps: 18,
  hosts: { tcp: tcpHost },
  bug: "drop-rst-event",
  cover: {
    syn: 40,
    syn_ack: 20,
    established: 10,
    fin: 5,
    closed: 2,
    reset: 15,
  },
  state: () => ({
    flows: {},
    wantEmit: null,
    hitSyn: false,
    hitSynAck: false,
    hitEst: false,
    hitFin: false,
    hitClosed: false,
    hitReset: false,
  }),
  choices(): Choice<Act>[] {
    const acts: Choice<Act>[] = [];
    for (const cport of [45000, 45001]) {
      acts.push(choice<Act>({ op: "tcp", oct: 1, cport, server: false, flags: 0x02, bad: false }, 3));
      acts.push(choice<Act>({ op: "tcp", oct: 1, cport, server: true, flags: 0x12, bad: false }, 3));
      acts.push(choice<Act>({ op: "tcp", oct: 1, cport, server: false, flags: 0x10, bad: false }, 3));
      acts.push(choice<Act>({ op: "tcp", oct: 1, cport, server: false, flags: 0x11, bad: false }, 2));
      acts.push(choice<Act>({ op: "tcp", oct: 1, cport, server: true, flags: 0x11, bad: false }, 2));
      acts.push(choice<Act>({ op: "tcp", oct: 1, cport, server: true, flags: 0x14, bad: false }, 1));
      acts.push(choice<Act>({ op: "tcp", oct: 1, cport, server: false, flags: 0x04, bad: false }, 1));
      acts.push(choice<Act>({ op: "tcp", oct: 1, cport, server: false, flags: 0x02, bad: true }, 1));
    }
    return acts;
  },
  act(w, a) {
    const k = `${a.oct}:${a.cport}`;
    let wantEmit = 0;
    if (!a.bad) {
      const { next, emit } = refTcpStep(w.state.flows[k], a.server, a.flags);
      if (next !== undefined) w.state.flows[k] = next;
      wantEmit = emit;
      if (emit === 1) w.state.hitSyn = true;
      if (emit === 2) w.state.hitSynAck = true;
      if (emit === 3) w.state.hitEst = true;
      if (emit === 4 || emit === 5) w.state.hitFin = true;
      if (emit === 6) w.state.hitClosed = true;
      if (emit === 7) w.state.hitReset = true;
    }
    w.state.wantEmit = wantEmit;
    w.hosts.tcp.send(a);
  },
  reply(w, _sent, raw) {
    const r = raw as Reply;
    const want = w.state.wantEmit;
    assert(want !== null, "want-emit-present");
    if (want === null) return;
    expect(r.action, "tcx-next-verdict").toEqual(0xffffffff);
    expect(r.state, "tcp-state-transition").toEqual(want);
    expect(r.eventCount, "tcp-event-count").toEqual(want === 0 ? 0 : 1);
    w.state.wantEmit = null;
  },
  check(w) {
    if (w.state.hitSyn) w.collect("syn");
    if (w.state.hitSynAck) w.collect("syn_ack");
    if (w.state.hitEst) w.collect("established");
    if (w.state.hitFin) w.collect("fin");
    if (w.state.hitClosed) w.collect("closed");
    if (w.state.hitReset) w.collect("reset");
  },
});
