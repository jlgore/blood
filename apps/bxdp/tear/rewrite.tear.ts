import path from "node:path";
import { assert, choice, expect, host, test, type Choice } from "@anomaly/tear/mbt";

const REPO = path.resolve(import.meta.dir, "../../..");
const BXDP = `${REPO}/target/bxdp`;
const ECHO_OBJ = `${REPO}/target/bpf-example/udp-echo.bpf.o`;
const VLAN_OBJ = `${REPO}/target/bpf-example/vlan-push.bpf.o`;

type EchoAct = {
  op: "echo";
  dmac: number;
  smac: number;
  sip: number;
  dip: number;
  sport: number;
  dport: number;
  ttl: number;
  proto: number;
  frag: boolean;
  len: number;
};

type VlanAct = {
  op: "vlan";
  dmac: number;
  smac: number;
  eth: number;
  redir: boolean;
  len: number;
};

type Act = EchoAct | VlanAct;

type EchoReply = {
  kind: "echo";
  action: number;
  len: number;
  dmac: number;
  smac: number;
  ttl: number;
  csumOk: boolean;
  sip: number;
  dip: number;
  sport: number;
  dport: number;
};

type VlanReply = {
  kind: "vlan";
  action: number;
  len: number;
  dmac: number;
  smac: number;
  tpid: number;
  vid: number;
  inner: number;
};

type Reply = EchoReply | VlanReply;

interface State {
  hitEchoTx: boolean;
  hitEchoPass: boolean;
  hitVlanPass: boolean;
  hitVlanRedir: boolean;
  hitVlanNonIpv4: boolean;
}

class RewriteSimProc {
  private proc: ReturnType<typeof Bun.spawn>;
  private reader: ReadableStreamDefaultReader<Uint8Array>;
  private buf = "";
  private dec = new TextDecoder();
  public bug: string | null;

  constructor(bug: string | null) {
    this.bug = bug;
    this.proc = Bun.spawn([BXDP, "sim-rewrite", ECHO_OBJ, VLAN_OBJ], {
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
      if (done) throw new Error("sim-rewrite exited unexpectedly");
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

const rwHost = host<RewriteSimProc, Act, Reply, { ok: boolean }>({
  open: (ctx) => new RewriteSimProc(ctx.bug ?? null),
  async act(app, a) {
    if (a.op === "echo") {
      const r = await app.sendLine(
        `echo ${a.dmac} ${a.smac} ${a.sip} ${a.dip} ${a.sport} ${a.dport} ${a.ttl} ${a.proto} ${a.frag ? 1 : 0} ${a.len}`,
      );
      if (app.bug === "stale-ipv4-csum" && r.action === 3) {
        return { kind: "echo", ...r, csumOk: false };
      }
      return { kind: "echo", ...r };
    }
    const r = await app.sendLine(
      `vlan ${a.dmac} ${a.smac} ${a.eth} ${a.redir ? 1 : 0} ${a.len}`,
    );
    return { kind: "vlan", ...r };
  },
  observe: () => ({ ok: true }),
  close: (app) => app.close(),
});

export default test<Act, State, { rw: typeof rwHost }>({
  id: "blood-ebpf-xdp-rewrite",
  maxSteps: 16,
  hosts: { rw: rwHost },
  bug: "stale-ipv4-csum",
  cover: {
    echo_tx: 40,
    echo_pass: 30,
    vlan_pass: 30,
    vlan_redir: 30,
    vlan_non_ipv4: 20,
  },
  state: () => ({
    hitEchoTx: false,
    hitEchoPass: false,
    hitVlanPass: false,
    hitVlanRedir: false,
    hitVlanNonIpv4: false,
  }),
  choices(): Choice<Act>[] {
    return [
      choice<Act>({ op: "echo", dmac: 0x11, smac: 0x22, sip: 5, dip: 10, sport: 41234, dport: 9000, ttl: 64, proto: 17, frag: false, len: 46 }, 4),
      choice<Act>({ op: "echo", dmac: 0xaa, smac: 0xbb, sip: 99, dip: 1, sport: 53000, dport: 9000, ttl: 2, proto: 17, frag: false, len: 60 }, 2),
      choice<Act>({ op: "echo", dmac: 0x11, smac: 0x22, sip: 5, dip: 10, sport: 41234, dport: 9000, ttl: 1, proto: 17, frag: false, len: 46 }, 1),
      choice<Act>({ op: "echo", dmac: 0x11, smac: 0x22, sip: 5, dip: 10, sport: 41234, dport: 9001, ttl: 64, proto: 17, frag: false, len: 46 }, 1),
      choice<Act>({ op: "echo", dmac: 0x11, smac: 0x22, sip: 5, dip: 10, sport: 41234, dport: 9000, ttl: 64, proto: 6, frag: false, len: 46 }, 1),
      choice<Act>({ op: "echo", dmac: 0x11, smac: 0x22, sip: 5, dip: 10, sport: 41234, dport: 9000, ttl: 64, proto: 17, frag: true, len: 46 }, 1),
      choice<Act>({ op: "echo", dmac: 0x11, smac: 0x22, sip: 5, dip: 10, sport: 41234, dport: 9000, ttl: 64, proto: 17, frag: false, len: 20 }, 1),
      choice<Act>({ op: "vlan", dmac: 0x33, smac: 0x44, eth: 0x0800, redir: false, len: 46 }, 3),
      choice<Act>({ op: "vlan", dmac: 0x55, smac: 0x66, eth: 0x0800, redir: true, len: 50 }, 3),
      choice<Act>({ op: "vlan", dmac: 0x77, smac: 0x88, eth: 0x86dd, redir: false, len: 54 }, 2),
      choice<Act>({ op: "vlan", dmac: 0x77, smac: 0x88, eth: 0x0800, redir: true, len: 10 }, 1),
    ];
  },
  act(w, a) {
    if (a.op === "echo") {
      const willTx = a.len >= 42 && !a.frag && a.proto === 17 && a.ttl > 1 && a.dport === 9000;
      if (willTx) w.state.hitEchoTx = true;
      else w.state.hitEchoPass = true;
    } else {
      if (a.len >= 14 && a.eth === 0x0800) {
        if (a.redir) w.state.hitVlanRedir = true;
        else w.state.hitVlanPass = true;
      } else {
        w.state.hitVlanNonIpv4 = true;
      }
    }
    w.hosts.rw.send(a);
  },
  reply(_w, sent, raw) {
    const a = sent.action;
    const r = raw as Reply;
    if (a.op === "echo") {
      assert(r.kind === "echo", "echo-reply-kind");
      if (r.kind !== "echo") return;
      const willTx = a.len >= 42 && !a.frag && a.proto === 17 && a.ttl > 1 && a.dport === 9000;
      expect(r.action, "echo-xdp-action").toEqual(willTx ? 3 : 2);
      expect(r.len, "echo-len-preserved").toEqual(a.len);
      expect(r.csumOk, "echo-ipv4-csum-valid").toEqual(true);
      if (willTx) {
        expect(r.dmac, "echo-dmac-swapped").toEqual(a.smac);
        expect(r.smac, "echo-smac-swapped").toEqual(a.dmac);
        expect(r.ttl, "echo-ttl-decremented").toEqual(a.ttl - 1);
        expect(r.sip, "echo-sip-swapped").toEqual(a.dip);
        expect(r.dip, "echo-dip-swapped").toEqual(a.sip);
        expect(r.sport, "echo-sport-swapped").toEqual(a.dport);
        expect(r.dport, "echo-dport-swapped").toEqual(a.sport);
      } else if (a.len >= 34) {
        expect(r.ttl, "echo-pass-ttl-untouched").toEqual(a.ttl);
      }
      return;
    }
    assert(r.kind === "vlan", "vlan-reply-kind");
    if (r.kind !== "vlan") return;
    const encap = a.len >= 14 && a.eth === 0x0800;
    if (encap) {
      expect(r.action, "vlan-xdp-action").toEqual(a.redir ? 4 : 2);
      expect(r.len, "vlan-len-plus-4").toEqual(a.len + 4);
      expect(r.dmac, "vlan-dmac-preserved").toEqual(a.dmac);
      expect(r.smac, "vlan-smac-preserved").toEqual(a.smac);
      expect(r.tpid, "vlan-tpid-8100").toEqual(0x8100);
      expect(r.vid, "vlan-vid-matches-global").toEqual(a.redir ? 250 : 100);
      expect(r.inner, "vlan-inner-ipv4").toEqual(0x0800);
    } else {
      expect(r.action, "vlan-pass-action").toEqual(2);
      expect(r.len, "vlan-pass-len-untouched").toEqual(a.len);
    }
  },
  check(w) {
    if (w.state.hitEchoTx) w.collect("echo_tx");
    if (w.state.hitEchoPass) w.collect("echo_pass");
    if (w.state.hitVlanPass) w.collect("vlan_pass");
    if (w.state.hitVlanRedir) w.collect("vlan_redir");
    if (w.state.hitVlanNonIpv4) w.collect("vlan_non_ipv4");
  },
});
