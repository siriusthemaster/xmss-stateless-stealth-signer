/**
 * Durable storage abstraction for the leaf guard.
 *
 * A Device models one physical signer: its persistent disk (snapshot-able, rolled back by VM or
 * disk snapshots) and an optional monotonic counter in a separate trust domain (secure element,
 * TPM NV counter, or a witness checkpoint anchor) that disk snapshots do NOT roll back.
 *
 * Writes become durable only through `commit()`, which models fsync + atomic rename + directory
 * fsync. A crash discards everything not committed.
 */

export interface DurableStore {
  read(name: string): Uint8Array | null;
  /** Stages a write; not durable until commit(). */
  write(name: string, data: Uint8Array): void;
  /** Makes all staged writes durable atomically. */
  commit(): void;
  /** Monotonic counter outside the snapshot domain, or null when the device has none. */
  readCounter(): bigint | null;
  /** Advances the external counter; must never move backwards. No-op without a counter. */
  bumpCounter(to: bigint): void;
}

export class SimulatedCrash extends Error {
  constructor(point: string) {
    super(`simulated crash at ${point}`);
    this.name = "SimulatedCrash";
  }
}

type Snapshot = { disk: Map<string, Uint8Array>; counter: bigint | null };

/** In-memory device with crash, snapshot and restore hooks for the chaos suite. */
export class SimDevice implements DurableStore {
  disk = new Map<string, Uint8Array>();
  staged = new Map<string, Uint8Array>();
  counter: bigint | null;
  /** Called before each durable operation with a label; may throw SimulatedCrash. */
  crashHook: ((point: string) => void) | null = null;
  commits = 0;

  constructor(opts: { monotonicCounter?: boolean } = {}) {
    this.counter = opts.monotonicCounter ? 0n : null;
  }

  private durable(name: string): Uint8Array | null {
    const v = this.disk.get(name);
    return v ? v.slice() : null;
  }

  read(name: string): Uint8Array | null {
    const s = this.staged.get(name);
    if (s) return s.slice();
    return this.durable(name);
  }

  write(name: string, data: Uint8Array): void {
    this.crashHook?.(`write:${name}`);
    this.staged.set(name, data.slice());
  }

  commit(): void {
    this.crashHook?.("commit:before");
    for (const [k, v] of this.staged) this.disk.set(k, v.slice());
    this.staged.clear();
    this.commits++;
    this.crashHook?.("commit:after");
  }

  readCounter(): bigint | null {
    return this.counter;
  }

  bumpCounter(to: bigint): void {
    if (this.counter === null) return;
    this.crashHook?.("counter:before");
    if (to > this.counter) this.counter = to;
    this.crashHook?.("counter:after");
  }

  /** Power loss: staged (uncommitted) writes vanish. */
  powerLoss(): void {
    this.staged.clear();
  }

  /** VM / disk snapshot of the persistent disk only. The monotonic counter is not included. */
  snapshotDisk(): Snapshot {
    const disk = new Map<string, Uint8Array>();
    for (const [k, v] of this.disk) disk.set(k, v.slice());
    return { disk, counter: this.counter };
  }

  restoreDisk(s: Snapshot): void {
    this.disk = new Map<string, Uint8Array>();
    for (const [k, v] of s.disk) this.disk.set(k, v.slice());
    this.staged.clear();
  }

  cloneForNewDevice(opts: { monotonicCounter?: boolean } = {}): SimDevice {
    const d = new SimDevice(opts);
    for (const [k, v] of this.disk) d.disk.set(k, v.slice());
    return d;
  }
}
