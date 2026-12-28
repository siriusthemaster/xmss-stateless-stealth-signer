/**
 * Chaos and crash-recovery fuzzer for the leaf guard.
 *
 * Each scenario owns one logical key and an ORACLE that records every signature actually released
 * to the outside world, including signatures released by processes that later crash. The oracle
 * flags a violation when the same scheme key (XMSS leaf, or hypertree index) is released for two
 * distinct digests.
 *
 * Faults injected at random:
 *   - power loss at any durable step (staged write, before/after commit, counter update)
 *   - VM / disk snapshot taken and restored later (same process, or after a reboot)
 *   - process restart (reboot), which loses the in-memory boot ticket
 *   - restore of a backup onto one or two new devices (multi-device restore)
 *   - state corruption (bit flip)
 *   - retry of previously requested messages
 */
import { LeafGuard, type FallbackReason } from "./leafGuard.ts";
import { SimDevice, SimulatedCrash } from "./storage.ts";
import { Prng, toHex } from "./bytes.ts";
import type { HypertreeParams } from "./hashsig.ts";

export interface Released {
  scheme: "xmss" | "hypertree";
  index: string;
  digest: string;
  message: string;
  device: string;
}

export interface ChaosStats {
  scenarios: number;
  operations: number;
  released: number;
  xmssReleased: number;
  hypertreeReleased: number;
  crashes: number;
  rollbacksSameProcess: number;
  rollbacksAfterReboot: number;
  reboots: number;
  multiDeviceRestores: number;
  corruptions: number;
  resigns: number;
  fallbackReasons: Record<string, number>;
  violations: { scenario: number; a: Released; b: Released }[];
  undetectableRollbackXmss: number;
}

interface Proc {
  dev: SimDevice;
  guard: LeafGuard;
  deviceId: Uint8Array;
  name: string;
}

export interface ChaosOptions {
  scenarios: number;
  opsPerScenario: number;
  seed: number;
  xmssHeight?: number;
  hypertree?: HypertreeParams;
}

const MASTER = new Uint8Array(32).fill(0x51);

function deviceId(n: number): Uint8Array {
  const d = new Uint8Array(32);
  d[0] = n & 0xff;
  d[1] = (n >>> 8) & 0xff;
  d[31] = 0xd0;
  return d;
}

export function runChaos(opts: ChaosOptions): ChaosStats {
  const prng = new Prng(opts.seed);
  const ht = opts.hypertree ?? { layerHeight: 3, layers: 4 };
  const height = opts.xmssHeight ?? 4;
  const stats: ChaosStats = {
    scenarios: opts.scenarios,
    operations: 0,
    released: 0,
    xmssReleased: 0,
    hypertreeReleased: 0,
    crashes: 0,
    rollbacksSameProcess: 0,
    rollbacksAfterReboot: 0,
    reboots: 0,
    multiDeviceRestores: 0,
    corruptions: 0,
    resigns: 0,
    fallbackReasons: {},
    violations: [],
    undetectableRollbackXmss: 0,
  };

  for (let sc = 0; sc < opts.scenarios; sc++) {
    // Device capabilities: 0 = counter present, 1 = no counter but caller accepts risk (ticket only),
    // 2 = no counter, safe default (stateless).
    const capability = prng.int(3);
    const withCounter = capability === 0;
    const allowRisky = capability === 1;
    const oracle = new Map<string, Released>();
    const requested: Uint8Array[] = [];
    let msgCounter = 0;

    const mkProc = (dev: SimDevice, id: Uint8Array, name: string): Proc => ({
      dev,
      deviceId: id,
      name,
      guard: new LeafGuard(dev, {
        masterSeed: MASTER,
        deviceId: id,
        xmssHeight: height,
        hypertree: ht,
        allowStatefulWithoutCounter: allowRisky,
      }),
    });

    const root = new SimDevice({ monotonicCounter: withCounter });
    const p0 = mkProc(root, deviceId(1), "d1");
    p0.guard.initialise();
    let procs: Proc[] = [p0];
    const snapshots: { snap: ReturnType<SimDevice["snapshotDisk"]>; proc: Proc }[] = [];

    const record = (p: Proc, r: ReturnType<LeafGuard["sign"]>, message: Uint8Array) => {
      const rel: Released = {
        scheme: r.kind,
        index: r.kind === "xmss" ? String(r.leaf) : r.index.toString(),
        digest: toHex(r.digest),
        message: toHex(message),
        device: p.name,
      };
      stats.released++;
      if (r.kind === "xmss") stats.xmssReleased++;
      else {
        stats.hypertreeReleased++;
        const reason: FallbackReason = r.reason;
        stats.fallbackReasons[reason] = (stats.fallbackReasons[reason] ?? 0) + 1;
      }
      if (r.reused) stats.resigns++;
      const key = `${rel.scheme}:${rel.index}`;
      const prev = oracle.get(key);
      if (prev && prev.digest !== rel.digest) stats.violations.push({ scenario: sc, a: prev, b: rel });
      if (!prev) oracle.set(key, rel);
    };

    for (let op = 0; op < opts.opsPerScenario; op++) {
      stats.operations++;
      const choice = prng.int(100);
      const p = procs[prng.int(procs.length)]!;

      if (choice < 55) {
        // sign (sometimes a retry)
        let m: Uint8Array;
        if (requested.length > 0 && prng.chance(0.25)) m = requested[prng.int(requested.length)]!;
        else {
          m = new TextEncoder().encode(`s${sc}-m${msgCounter++}-${prng.nextU32()}`);
          requested.push(m);
        }
        // maybe crash mid-sign
        let crashAt = -1;
        if (prng.chance(0.3)) crashAt = prng.int(6);
        let step = 0;
        p.dev.crashHook = () => {
          if (crashAt >= 0 && step++ === crashAt) throw new SimulatedCrash("chaos");
        };
        try {
          const r = p.guard.sign(m);
          p.dev.crashHook = null;
          record(p, r, m);
        } catch (e) {
          p.dev.crashHook = null;
          if (!(e instanceof SimulatedCrash)) throw e;
          stats.crashes++;
          p.dev.powerLoss();
          // crash restarts the process: in-memory ticket lost
          p.guard = mkProc(p.dev, p.deviceId, p.name).guard;
          p.guard.boot();
        }
      } else if (choice < 65) {
        snapshots.push({ snap: p.dev.snapshotDisk(), proc: p });
      } else if (choice < 78) {
        const mine = snapshots.filter((s) => s.proc === p);
        if (mine.length === 0) continue;
        const s = mine[prng.int(mine.length)]!;
        p.dev.restoreDisk(s.snap);
        if (prng.chance(0.5)) {
          stats.rollbacksSameProcess++;
        } else {
          stats.rollbacksAfterReboot++;
          p.guard = mkProc(p.dev, p.deviceId, p.name).guard;
          p.guard.boot();
        }
      } else if (choice < 85) {
        stats.reboots++;
        p.dev.powerLoss();
        p.guard = mkProc(p.dev, p.deviceId, p.name).guard;
        p.guard.boot();
      } else if (choice < 95) {
        // restore backup onto one or two NEW devices with fresh device ids and no counter
        stats.multiDeviceRestores++;
        const n = prng.chance(0.5) ? 2 : 1;
        const base = 10 + procs.length;
        for (let k = 0; k < n; k++) {
          // Half of the restored devices come up with a fresh (zero) local counter.
          const clone = p.dev.cloneForNewDevice({ monotonicCounter: prng.chance(0.5) });
          const np = mkProc(clone, deviceId(base + k), `r${base + k}`);
          np.guard.boot();
          procs.push(np);
        }
      } else {
        const raw = p.dev.disk.get("leafguard.state");
        if (raw && raw.length > 12) {
          stats.corruptions++;
          const c = raw.slice();
          const i = prng.int(c.length);
          c[i] = c[i]! ^ (1 << prng.int(8));
          p.dev.disk.set("leafguard.state", c);
        }
      }
    }
  }
  return stats;
}
