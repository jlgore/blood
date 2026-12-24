import path from "node:path";
import { assert, choice, expect, host, test, type Choice } from "@anomaly/tear/mbt";

const REPO = path.resolve(import.meta.dir, "../../..");
const BXDP = `${REPO}/target/bxdp`;
const CAP = 4;

function ipKey(oct: number): string {
  return String((0xc0000200 | oct) >>> 0);
}

function encodePolicy(rate: number, burst = 0): number {
  return Number((BigInt(burst) << 32n) | BigInt(rate));
}

interface RuleSpec {
  oct: number;
  rate: number;
  burst?: number;
}

type Act =
  | { op: "setValid"; rules: RuleSpec[]; clear?: boolean }
  | { op: "setBad"; kind: "syntax" | "empty" | "dup" | "overcap" }
  | { op: "bump"; oct: number; att: number; bkt: number }
  | { op: "faultWrite"; writeIdx: number; failRollback: boolean; tag: string }
  | { op: "faultAlways"; tag: string }
  | { op: "recover" }
  | { op: "tick" };

interface ReloadReply {
  ok: boolean;
  cap: number;
  mapDirty: boolean;
  applyCalls: number;
  e2bigHits: number;
  missingCounterViolation: boolean;
  stateRules: Record<string, number>;
  limits: Record<string, number>;
  attempts: Record<string, number>;
  buckets: Record<string, number>;
  ops: string[];
  out: string;
  err: string;
}

type Reply = { kind: "ok" } | { kind: "reload"; data: ReloadReply };

type FaultMode =
  | { kind: "none" }
  | { kind: "write"; writeIdx: number; failRollback: boolean; tag: string }
  | { kind: "always"; tag: string };

interface State {
  activeRules: Record<string, number>;
  fileValid: boolean;
  filePolicyText: string;
  activePolicyText: string;
  fileRules: Record<string, number>;
  mapDirty: boolean;
  fault: FaultMode;
  prevLimits: Record<string, number>;
  prevAttempts: Record<string, number>;
  prevBuckets: Record<string, number>;
  // Coverage flags
  hitFullCapSwap: boolean;
  hitDisjointReplace: boolean;
  hitMidApplyRollback: boolean;
  hitDirtyRecoverMalformed: boolean;
  hitClearPolicy: boolean;
  hitCounterPreserved: boolean;
  hitPublishBeforeDelete: boolean;
}

class ReconcileSimProc {
  private proc: ReturnType<typeof Bun.spawn>;
  private reader: ReadableStreamDefaultReader<Uint8Array>;
  private buf = "";
  private dec = new TextDecoder();
  public bug: string | null;

  constructor(cap: number, bug: string | null) {
    this.bug = bug;
    this.proc = Bun.spawn([BXDP, "sim-reconcile", String(cap)], {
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
      if (done) throw new Error("sim-reconcile exited unexpectedly");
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

function rulesToCmd(rules: RuleSpec[], clear?: boolean): string {
  if (clear || rules.length === 0) return "write clear";
  const parts = rules.map((r) => (r.burst ? `${r.oct}:${r.rate}:${r.burst}` : `${r.oct}:${r.rate}`));
  return `write rules ${parts.join(" ")}`;
}

function rulesToText(rules: RuleSpec[], clear?: boolean): string {
  if (clear || rules.length === 0) return "clear\n";
  return rules.map((r) => (r.burst ? `192.0.2.${r.oct} ${r.rate} ${r.burst}\n` : `192.0.2.${r.oct} ${r.rate}\n`)).join("");
}

function rulesToMap(rules: RuleSpec[], clear?: boolean): Record<string, number> {
  const m: Record<string, number> = {};
  if (clear) return m;
  for (const r of rules) {
    m[ipKey(r.oct)] = encodePolicy(r.rate, r.burst ?? 0);
  }
  return m;
}

function sortedKeys(m: Record<string, number>): string[] {
  return Object.keys(m).sort();
}

function unionSize(a: Record<string, number>, b: Record<string, number>): number {
  const s = new Set([...Object.keys(a), ...Object.keys(b)]);
  return s.size;
}

function intersectKeys(a: Record<string, number>, b: Record<string, number>): string[] {
  return Object.keys(a)
    .filter((k) => k in b)
    .sort();
}

function mapsEqual(a: Record<string, number>, b: Record<string, number>): boolean {
  const ak = sortedKeys(a);
  const bk = sortedKeys(b);
  if (ak.length !== bk.length) return false;
  for (let i = 0; i < ak.length; i++) {
    if (ak[i] !== bk[i] || a[ak[i]] !== b[bk[i]]) return false;
  }
  return true;
}

const recHost = host<ReconcileSimProc, Act, Reply, { ok: boolean }>({
  open: (ctx) => new ReconcileSimProc(CAP, ctx.bug ?? null),
  async act(app, a) {
    if (a.op === "setValid") {
      await app.sendLine(rulesToCmd(a.rules, a.clear));
      const data = (await app.sendLine("reload")) as ReloadReply;
      if (app.bug === "drop-dirty-flag" && data.mapDirty) {
        return { kind: "reload", data: { ...data, mapDirty: false } };
      }
      return { kind: "reload", data };
    }
    if (a.op === "setBad") {
      await app.sendLine(`write bad ${a.kind}`);
      const data = (await app.sendLine("reload")) as ReloadReply;
      return { kind: "reload", data };
    }
    if (a.op === "bump") {
      await app.sendLine(`bump ${a.oct} ${a.att} ${a.bkt}`);
      return { kind: "ok" };
    }
    if (a.op === "faultWrite") {
      await app.sendLine(`fault write ${a.writeIdx} ${a.failRollback ? 1 : 0} ${a.tag}`);
      return { kind: "ok" };
    }
    if (a.op === "faultAlways") {
      await app.sendLine(`fault always ${a.tag}`);
      return { kind: "ok" };
    }
    if (a.op === "recover") {
      await app.sendLine("fault clear");
      const data = (await app.sendLine("reload")) as ReloadReply;
      return { kind: "reload", data };
    }
    const data = (await app.sendLine("reload")) as ReloadReply;
    return { kind: "reload", data };
  },
  observe: () => ({ ok: true }),
  close: (app) => app.close(),
});

const PRESET_FULL_A: RuleSpec[] = [
  { oct: 1, rate: 5 },
  { oct: 2, rate: 10, burst: 20 },
  { oct: 3, rate: 15 },
  { oct: 4, rate: 20, burst: 40 },
];
const PRESET_FULL_SWAP: RuleSpec[] = [
  { oct: 2, rate: 10, burst: 20 },
  { oct: 3, rate: 17 },
  { oct: 4, rate: 20, burst: 40 },
  { oct: 5, rate: 25 },
];
const PRESET_FULL_ROTATE: RuleSpec[] = [
  { oct: 3, rate: 15 },
  { oct: 4, rate: 22 },
  { oct: 5, rate: 25 },
  { oct: 6, rate: 30, burst: 50 },
];
const PRESET_FULL_DISJOINT: RuleSpec[] = [
  { oct: 5, rate: 50 },
  { oct: 6, rate: 60 },
  { oct: 7, rate: 70, burst: 100 },
  { oct: 8, rate: 80 },
];
const PRESET_HALF_A: RuleSpec[] = [
  { oct: 1, rate: 5 },
  { oct: 2, rate: 8 },
];
const PRESET_HALF_B: RuleSpec[] = [
  { oct: 2, rate: 9, burst: 12 },
  { oct: 3, rate: 12 },
];
const PRESET_SINGLE: RuleSpec[] = [{ oct: 1, rate: 7 }];

export default test<Act, State, { rec: typeof recHost }>({
  id: "blood-ebpf-reconcile",
  maxSteps: 22,
  hosts: { rec: recHost },
  bug: "drop-dirty-flag",
  cover: {
    full_cap_swap: 15,
    disjoint_replace: 10,
    mid_apply_rollback: 15,
    dirty_recover_malformed: 10,
    clear_policy: 10,
    counter_preserved: 15,
    publish_before_delete: 20,
  },
  state: () => ({
    activeRules: {},
    fileValid: true,
    filePolicyText: "clear\n",
    activePolicyText: "clear\n",
    fileRules: {},
    mapDirty: false,
    fault: { kind: "none" },
    prevLimits: {},
    prevAttempts: {},
    prevBuckets: {},
    hitFullCapSwap: false,
    hitDisjointReplace: false,
    hitMidApplyRollback: false,
    hitDirtyRecoverMalformed: false,
    hitClearPolicy: false,
    hitCounterPreserved: false,
    hitPublishBeforeDelete: false,
  }),
  choices(w): Choice<Act>[] {
    const out: Choice<Act>[] = [
      choice<Act>({ op: "setValid", rules: PRESET_HALF_A }, 3),
      choice<Act>({ op: "setValid", rules: PRESET_HALF_B }, 3),
      choice<Act>({ op: "setValid", rules: PRESET_FULL_A }, 4),
      choice<Act>({ op: "setValid", rules: PRESET_FULL_SWAP }, 4),
      choice<Act>({ op: "setValid", rules: PRESET_FULL_ROTATE }, 3),
      choice<Act>({ op: "setValid", rules: PRESET_FULL_DISJOINT }, 4),
      choice<Act>({ op: "setValid", rules: PRESET_SINGLE }, 2),
      choice<Act>({ op: "setValid", rules: [], clear: true }, 2),
      choice<Act>({ op: "setBad", kind: "syntax" }, 2),
      choice<Act>({ op: "setBad", kind: "empty" }, 1),
      choice<Act>({ op: "setBad", kind: "dup" }, 1),
      choice<Act>({ op: "setBad", kind: "overcap" }, 2),
      choice<Act>({ op: "faultWrite", writeIdx: 1, failRollback: false, tag: "w1" }, 2),
      choice<Act>({ op: "faultWrite", writeIdx: 3, failRollback: false, tag: "w3" }, 3),
      choice<Act>({ op: "faultWrite", writeIdx: 5, failRollback: false, tag: "w5" }, 2),
      choice<Act>({ op: "faultWrite", writeIdx: 2, failRollback: true, tag: "rb2" }, 3),
      choice<Act>({ op: "faultWrite", writeIdx: 4, failRollback: true, tag: "rb4" }, 2),
      choice<Act>({ op: "faultAlways", tag: "down" }, 1),
      choice<Act>({ op: "tick" }, 1),
    ];
    if (w.state.fault.kind !== "none" || w.state.mapDirty) {
      out.push(choice<Act>({ op: "recover" }, 6));
    }
    if (w.state.mapDirty && w.state.fileValid) {
      // Boost writing a malformed policy while dirty to exercise dirty-map recovery on malformed files!
      out.push(choice<Act>({ op: "setBad", kind: "syntax" }, 10));
    }
    if (w.state.mapDirty && !w.state.fileValid && w.state.fault.kind !== "none") {
      // Strongly boost recovery once dirty + malformed so dirty-map recovery on malformed file is well-exercised.
      out.push(choice<Act>({ op: "recover" }, 12));
    }
    const activeKeys = Object.keys(w.state.prevLimits);
    if (activeKeys.length > 0) {
      const oct = Number(activeKeys[0]) & 0xff;
      out.push(choice<Act>({ op: "bump", oct, att: 42, bkt: 99 }, 3));
    }
    return out;
  },
  act(w, a) {
    if (a.op === "bump") {
      const k = ipKey(a.oct);
      if (k in w.state.prevAttempts) w.state.prevAttempts[k] = a.att;
      if (k in w.state.prevBuckets) w.state.prevBuckets[k] = a.bkt;
      w.hosts.rec.send(a);
      return;
    }
    if (a.op === "faultWrite") {
      w.state.fault = { kind: "write", writeIdx: a.writeIdx, failRollback: a.failRollback, tag: a.tag };
      w.hosts.rec.send(a);
      return;
    }
    if (a.op === "faultAlways") {
      w.state.fault = { kind: "always", tag: a.tag };
      w.hosts.rec.send(a);
      return;
    }
    if (a.op === "recover") {
      w.state.fault = { kind: "none" };
      w.hosts.rec.send(a);
      return;
    }
    if (a.op === "setValid") {
      w.state.fileValid = true;
      w.state.filePolicyText = rulesToText(a.rules, a.clear);
      w.state.fileRules = rulesToMap(a.rules, a.clear);
      w.hosts.rec.send(a);
      return;
    }
    if (a.op === "setBad") {
      w.state.fileValid = false;
      w.state.filePolicyText = `bad:${a.kind}`;
      w.hosts.rec.send(a);
      return;
    }
    w.hosts.rec.send(a);
  },
  reply(w, sent, raw) {
    const r = raw as Reply;
    if (r.kind === "ok") return;
    const d = r.data;
    const st = w.state;

    // -------------------------------------------------------------------------
    // UNIVERSAL INVARIANTS (must hold after EVERY SINGLE step, dirty or clean!)
    // -------------------------------------------------------------------------

    // 1. Capacity never exceeded & E2BIG never occurs on valid <= cap policies.
    expect(d.e2bigHits, "no-e2big-ever").toEqual(0);
    assert(Object.keys(d.limits).length <= CAP, "limits-within-cap");
    assert(Object.keys(d.attempts).length <= CAP, "attempts-within-cap");
    assert(Object.keys(d.buckets).length <= CAP, "buckets-within-cap");

    // 2. Fail-closed firewall invariant: EVERY key in limits ALWAYS has backing attempts & buckets
    // (both checked inside sim_maps_op on every single write AND checked on the final map state!).
    expect(d.missingCounterViolation, "no-mid-write-missing-counter").toEqual(false);
    for (const k of Object.keys(d.limits)) {
      assert(k in d.attempts, `limit-${k}-has-attempts`);
      assert(k in d.buckets, `limit-${k}-has-buckets`);
    }

    // 3. Untouched active rules in old ∩ target are NEVER removed from limits!
    const wasDirty = st.mapDirty;
    const oldLimits = st.prevLimits;
    const oldAttempts = st.prevAttempts;
    const oldBuckets = st.prevBuckets;
    const hadFault = st.fault.kind !== "none";

    // Determine whether reload_policy actually entered an apply path
    const fileChanged = st.filePolicyText !== st.activePolicyText;
    const targetRules = st.fileValid ? st.fileRules : st.activeRules;

    if (!hadFault) {
      // Kernel is completely healthy on this step!
      // Therefore maps MUST be clean afterwards!
      expect(d.mapDirty, "healthy-kernel-leaves-clean-maps").toEqual(false);

      if (st.fileValid) {
        if (fileChanged || wasDirty) {
          // Valid policy applied cleanly!
          expect(d.applyCalls, "healthy-valid-apply-once").toEqual(1);
          assert(mapsEqual(d.stateRules, st.fileRules), "state-rules-match-file");
          assert(mapsEqual(d.limits, st.fileRules), "limits-match-file");
          expect(sortedKeys(d.attempts), "attempts-keys-match-file").toEqual(sortedKeys(st.fileRules));
          expect(sortedKeys(d.buckets), "buckets-keys-match-file").toEqual(sortedKeys(st.fileRules));

          // Check untouched rules were NEVER removed from limits and preserved counters!
          const untouched = intersectKeys(oldLimits, st.fileRules);
          for (const k of untouched) {
            assert(!d.ops.includes(`remove:limits:${k}`), `untouched-limit-${k}-never-removed`);
            expect(d.attempts[k], `untouched-attempts-${k}-preserved`).toEqual(oldAttempts[k]);
            expect(d.buckets[k], `untouched-buckets-${k}-preserved`).toEqual(oldBuckets[k]);
            if (oldAttempts[k] > 0 || oldBuckets[k] > 0) {
              st.hitCounterPreserved = true;
            }
          }

          // When old ∪ new <= cap and clean prior state: all new limits are published BEFORE any old limit is deleted!
          const uSize = unionSize(oldLimits, st.fileRules);
          if (!wasDirty && uSize <= CAP) {
            let lastLimitInsert = -1;
            let firstLimitRemove = d.ops.length;
            for (let i = 0; i < d.ops.length; i++) {
              if (d.ops[i].startsWith("insert:limits:")) lastLimitInsert = i;
              if (d.ops[i].startsWith("remove:limits:") && firstLimitRemove === d.ops.length) firstLimitRemove = i;
            }
            if (lastLimitInsert >= 0 && firstLimitRemove < d.ops.length) {
              assert(lastLimitInsert < firstLimitRemove, "publish-limits-before-delete-when-fits");
              st.hitPublishBeforeDelete = true;
            }
          }

          // Track coverage goals!
          const oldSize = Object.keys(oldLimits).length;
          const newSize = Object.keys(st.fileRules).length;
          if (!wasDirty && oldSize === CAP && newSize === CAP && !mapsEqual(oldLimits, st.fileRules)) {
            st.hitFullCapSwap = true;
            if (untouched.length === 0) {
              st.hitDisjointReplace = true;
            }
          }
          if (newSize === 0 && oldSize > 0) {
            st.hitClearPolicy = true;
          }

          st.activeRules = { ...st.fileRules };
          st.activePolicyText = st.filePolicyText;
        } else {
          // No change and already clean -> no apply calls!
          expect(d.applyCalls, "noop-valid-no-apply").toEqual(0);
          assert(mapsEqual(d.limits, st.activeRules), "noop-limits-unchanged");
        }
      } else {
        // Malformed policy file with healthy kernel!
        if (wasDirty) {
          // Dirty maps MUST reconcile back to previous state.rules EVEN THOUGH the file is malformed!
          expect(d.applyCalls, "dirty-malformed-reconciles-previous").toEqual(1);
          assert(mapsEqual(d.stateRules, st.activeRules), "dirty-malformed-keeps-state-rules");
          assert(mapsEqual(d.limits, st.activeRules), "dirty-malformed-restores-limits");
          expect(sortedKeys(d.attempts), "dirty-malformed-restores-attempts").toEqual(sortedKeys(st.activeRules));
          expect(sortedKeys(d.buckets), "dirty-malformed-restores-buckets").toEqual(sortedKeys(st.activeRules));
          st.hitDirtyRecoverMalformed = true;
        } else {
          // Clean maps + malformed file -> MUST NOT touch maps!
          expect(d.applyCalls, "clean-malformed-no-apply").toEqual(0);
          assert(mapsEqual(d.limits, st.activeRules), "clean-malformed-limits-unchanged");
        }
      }
      st.mapDirty = false;
    } else {
      // A fault was armed before this reload!
      if (d.mapDirty) {
        // Rollback failed -> state.rules MUST still equal previous activeRules, and fault is now fail_always!
        assert(mapsEqual(d.stateRules, st.activeRules), "dirty-keeps-prev-state-rules");
        st.mapDirty = true;
        st.fault = { kind: "always", tag: "sticky" };
      } else if (st.fileValid && (fileChanged || wasDirty) && d.applyCalls === 1 && mapsEqual(d.stateRules, st.fileRules)) {
        // Fault write index was larger than total writes performed -> apply succeeded cleanly!
        assert(mapsEqual(d.limits, st.fileRules), "fault-untriggered-limits-match-file");
        expect(sortedKeys(d.attempts), "fault-untriggered-attempts-match-file").toEqual(sortedKeys(st.fileRules));
        expect(sortedKeys(d.buckets), "fault-untriggered-buckets-match-file").toEqual(sortedKeys(st.fileRules));
        st.activeRules = { ...st.fileRules };
        st.activePolicyText = st.filePolicyText;
        st.mapDirty = false;
        // One-shot write fault that didn't trigger still remains armed in SimMaps until cleared or triggered,
        // wait: sim.writes was reset at start of reload, so if fail_on_write wasn't hit, it stays armed.
      } else if (!st.fileValid && wasDirty && d.applyCalls === 1) {
        // Fault write index was not hit during dirty-map recovery on malformed file -> reconciled cleanly!
        assert(mapsEqual(d.stateRules, st.activeRules), "fault-untriggered-dirty-malformed-keeps-state-rules");
        assert(mapsEqual(d.limits, st.activeRules), "fault-untriggered-dirty-malformed-restores-limits");
        expect(sortedKeys(d.attempts), "fault-untriggered-dirty-malformed-restores-attempts").toEqual(
          sortedKeys(st.activeRules),
        );
        expect(sortedKeys(d.buckets), "fault-untriggered-dirty-malformed-restores-buckets").toEqual(
          sortedKeys(st.activeRules),
        );
        st.hitDirtyRecoverMalformed = true;
        st.mapDirty = false;
      } else if (d.applyCalls === 2) {
        // Mid-apply failure triggered AND clean rollback succeeded!
        assert(mapsEqual(d.stateRules, st.activeRules), "rollback-keeps-state-rules");
        assert(mapsEqual(d.limits, st.activeRules), "rollback-restores-exact-limits");
        expect(sortedKeys(d.attempts), "rollback-restores-attempts-keys").toEqual(sortedKeys(st.activeRules));
        expect(sortedKeys(d.buckets), "rollback-restores-buckets-keys").toEqual(sortedKeys(st.activeRules));
        // If old ∪ target <= CAP and wasn't dirty before, Step 0 did no pre-evictions, so counters are preserved too!
        if (!wasDirty && unionSize(oldLimits, targetRules) <= CAP) {
          for (const k of Object.keys(st.activeRules)) {
            expect(d.attempts[k], `rollback-preserves-attempts-${k}`).toEqual(oldAttempts[k]);
            expect(d.buckets[k], `rollback-preserves-buckets-${k}`).toEqual(oldBuckets[k]);
          }
        }
        st.hitMidApplyRollback = true;
        st.mapDirty = false;
        // One-shot write fault was consumed!
        if (st.fault.kind === "write" && !st.fault.failRollback) {
          st.fault = { kind: "none" };
        }
      } else {
        // No apply happened (e.g. clean + malformed file, or clean + unchanged file)
        assert(mapsEqual(d.stateRules, st.activeRules), "fault-idle-keeps-state-rules");
        assert(mapsEqual(d.limits, st.activeRules), "fault-idle-keeps-limits");
      }
    }

    // Update shadow map snapshots to the exact observed maps for the next step
    st.prevLimits = { ...d.limits };
    st.prevAttempts = { ...d.attempts };
    st.prevBuckets = { ...d.buckets };
  },
  check(w) {
    if (w.state.hitFullCapSwap) w.collect("full_cap_swap");
    if (w.state.hitDisjointReplace) w.collect("disjoint_replace");
    if (w.state.hitMidApplyRollback) w.collect("mid_apply_rollback");
    if (w.state.hitDirtyRecoverMalformed) w.collect("dirty_recover_malformed");
    if (w.state.hitClearPolicy) w.collect("clear_policy");
    if (w.state.hitCounterPreserved) w.collect("counter_preserved");
    if (w.state.hitPublishBeforeDelete) w.collect("publish_before_delete");
  },
});
