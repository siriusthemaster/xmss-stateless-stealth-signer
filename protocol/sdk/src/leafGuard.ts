/**
 * Crash-safe deterministic XMSS leaf guard with stateless hypertree fallback.
 *
 * Invariants enforced by this module:
 *   I1  Write-ahead reservation: leaf i is durably marked used (nextLeaf = i + 1, reservation
 *       record written, fsync + rename) BEFORE any signature byte for leaf i is computed.
 *   I2  A stateful leaf is only handed out when the guard can prove its persistent state is fresh:
 *         - an external monotonic counter (secure element / TPM / witness anchor) exists and is
 *           not ahead of the persisted generation, or
 *         - no counter exists, the caller explicitly accepts undetectable rollback risk, AND the
 *           state carries a one-time boot ticket equal to the ticket held by the running process.
 *       Otherwise the guard signs with the stateless hypertree (index = PRF(message)), which keeps
 *       no state and therefore cannot be rolled back into reuse.
 *   I3  Re-signing a digest that already has a reservation returns a signature for the SAME leaf
 *       (deterministic), so retries after a crash never consume or collide a second leaf.
 *   I4  Once fallback mode is entered it is persisted; the guard never returns to stateful mode
 *       for this key on this state.
 *
 * The boot ticket closes same-process VM snapshot rollback without a counter: restoring a snapshot
 * rewinds the disk ticket, but the live process keeps the newer ticket in memory, so the mismatch
 * is detected. A rollback across process restarts without a counter is NOT detectable; see README.
 */
import { concatBytes, crc32, equalBytes, toByte, utf8, toHex } from "./bytes.ts";
import type { DurableStore } from "./storage.ts";
import {
  Adrs,
  DEFAULT_HYPERTREE,
  HashSuite,
  Hypertree,
  XmssTree,
  encodeHypertreeSignature,
  encodeXmssSignature,
  hypertreeIndexBits,
  type HashName,
  type HypertreeParams,
  type HypertreeSignature,
  type XmssPublicKey,
  type XmssSignature,
} from "./hashsig.ts";

export const STATE_FILE = "leafguard.state";
export const TICKET_FILE = "leafguard.ticket";

const MAGIC = utf8("PQLG01");

export interface LeafGuardConfig {
  masterSeed: Uint8Array;
  /** Runtime device identity (hardware-derived, not part of a backup). */
  deviceId: Uint8Array;
  xmssHeight: number;
  hash?: HashName;
  hypertree?: HypertreeParams;
  /**
   * Allow stateful signing when the device has no external monotonic counter. Safe only against
   * crashes and same-process snapshot rollback (boot ticket). NOT safe across reboots after a
   * snapshot rollback. Default false: without a counter the guard uses the stateless hypertree.
   */
  allowStatefulWithoutCounter?: boolean;
  /** Domain separation context bound into every signed digest (e.g. chain id, stealth account). */
  context?: Uint8Array;
}

export type FallbackReason =
  | "none"
  | "rollback-counter"
  | "anchor-behind"
  | "rollback-ticket"
  | "device-mismatch"
  | "no-monotonic-anchor"
  | "state-corrupt"
  | "leaves-exhausted"
  | "already-fallback";

export type GuardSignature =
  | { kind: "xmss"; leaf: number; digest: Uint8Array; signature: XmssSignature; encoded: Uint8Array; reused: boolean }
  | { kind: "hypertree"; index: bigint; digest: Uint8Array; signature: HypertreeSignature; encoded: Uint8Array; reused: boolean; reason: FallbackReason };

interface Reservation {
  kind: 0 | 1; // 0 = xmss leaf, 1 = hypertree index
  index: bigint;
  digest: Uint8Array;
}

interface GuardState {
  fallback: boolean;
  nextLeaf: number;
  generation: bigint;
  deviceId: Uint8Array;
  keyId: Uint8Array;
  reservations: Reservation[];
}

export interface GuardEvent {
  type: "reserve" | "resign" | "fallback" | "release";
  detail: string;
}

function u64(b: Uint8Array, off: number): bigint {
  let v = 0n;
  for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(b[off + i]!);
  return v;
}

function encodeState(s: GuardState): Uint8Array {
  const parts: Uint8Array[] = [
    MAGIC,
    new Uint8Array([1, s.fallback ? 1 : 0]),
    toByte(s.nextLeaf, 4),
    toByte(s.generation, 8),
    s.deviceId,
    s.keyId,
    toByte(s.reservations.length, 4),
  ];
  for (const r of s.reservations) parts.push(new Uint8Array([r.kind]), toByte(r.index, 8), r.digest);
  const body = concatBytes(...parts);
  return concatBytes(body, toByte(crc32(body), 4));
}

function decodeState(b: Uint8Array): GuardState | null {
  if (b.length < 6 + 2 + 4 + 8 + 32 + 32 + 4 + 4) return null;
  if (!equalBytes(b.subarray(0, 6), MAGIC)) return null;
  const body = b.subarray(0, b.length - 4);
  const crc = ((b[b.length - 4]! << 24) | (b[b.length - 3]! << 16) | (b[b.length - 2]! << 8) | b[b.length - 1]!) >>> 0;
  if (crc32(body) !== crc) return null;
  if (b[6] !== 1) return null;
  let off = 8;
  const nextLeaf = ((b[off]! << 24) | (b[off + 1]! << 16) | (b[off + 2]! << 8) | b[off + 3]!) >>> 0;
  off += 4;
  const generation = u64(b, off);
  off += 8;
  const deviceId = b.slice(off, off + 32);
  off += 32;
  const keyId = b.slice(off, off + 32);
  off += 32;
  const n = ((b[off]! << 24) | (b[off + 1]! << 16) | (b[off + 2]! << 8) | b[off + 3]!) >>> 0;
  off += 4;
  if (b.length !== off + n * 41 + 4) return null;
  const reservations: Reservation[] = [];
  for (let i = 0; i < n; i++) {
    const kind = b[off]!;
    if (kind !== 0 && kind !== 1) return null;
    reservations.push({ kind, index: u64(b, off + 1), digest: b.slice(off + 9, off + 41) });
    off += 41;
  }
  return { fallback: b[7] === 1, nextLeaf, generation, deviceId, keyId, reservations };
}

export class LeafGuard {
  readonly suite: HashSuite;
  readonly xmss: XmssTree;
  readonly hypertree: Hypertree;
  readonly htParams: HypertreeParams;
  readonly keyId: Uint8Array;
  private readonly htIndexKey: Uint8Array;
  readonly events: GuardEvent[] = [];
  private cfg: LeafGuardConfig;
  private store: DurableStore;
  private context: Uint8Array;
  /** Boot ticket held by this live process; never written to a snapshot-able location by callers. */
  private processTicket: bigint | null = null;
  private initialised = false;
  /**
   * True once this guard instance was created by boot() on existing state, i.e. after a process
   * restart. Without an external monotonic counter the boot ticket lives on the snapshot-able disk,
   * so a rollback followed by a restart re-synchronises it. After a restart, stateful XMSS therefore
   * requires the external counter, even if allowStatefulWithoutCounter is set.
   */
  private restarted = false;

  constructor(store: DurableStore, cfg: LeafGuardConfig) {
    if (cfg.deviceId.length !== 32) throw new Error("deviceId must be 32 bytes");
    this.store = store;
    this.cfg = cfg;
    this.suite = new HashSuite(cfg.hash ?? "keccak256");
    this.htParams = cfg.hypertree ?? DEFAULT_HYPERTREE;
    // Domain-separated master seeds: the stateful tree and the stateless hypertree never share keys.
    const mk = (label: string) => this.suite.H(concatBytes(utf8(`pq-leafguard/${label}/v1`), cfg.masterSeed));
    this.xmss = new XmssTree(mk("stateful-xmss"), cfg.xmssHeight, this.suite.name);
    this.hypertree = new Hypertree(mk("stateless-hypertree"), this.htParams, this.suite.name);
    this.htIndexKey = mk("hypertree-index-prf");
    const pk = this.xmss.publicKey();
    const hpk = this.hypertree.publicKey();
    this.keyId = this.suite.H(
      concatBytes(
        utf8("pq-leafguard/key-id/v2"),
        pk.root,
        pk.pubSeed,
        new Uint8Array([cfg.xmssHeight]),
        hpk.root,
        hpk.pubSeed,
        new Uint8Array([this.htParams.layerHeight, this.htParams.layers]),
      ),
    );
    this.context = cfg.context ?? new Uint8Array(0);
  }

  publicKeys(): { xmss: XmssPublicKey; hypertree: XmssPublicKey; keyId: Uint8Array } {
    return { xmss: this.xmss.publicKey(), hypertree: this.hypertree.publicKey(), keyId: this.keyId };
  }

  /** Digest actually signed: binds scheme domain, key id and caller context to the message. */
  digestFor(message: Uint8Array, kind: "xmss" | "hypertree"): Uint8Array {
    return this.suite.H(
      concatBytes(utf8(`pq-leafguard/digest/${kind}/v1`), this.keyId, toByte(this.context.length, 4), this.context, message),
    );
  }

  /**
   * Creates fresh state for a new key on this device. Must not be called on restored backups.
   */
  initialise(): void {
    const st: GuardState = {
      fallback: false,
      nextLeaf: 0,
      generation: 1n,
      deviceId: this.cfg.deviceId,
      keyId: this.keyId,
      reservations: [],
    };
    this.store.write(STATE_FILE, encodeState(st));
    this.processTicket = 1n;
    this.store.write(TICKET_FILE, toByte(1n, 8));
    this.store.commit();
    this.store.bumpCounter(1n);
    this.initialised = true;
  }

  /**
   * Call once when a process starts using existing state (boot). Rotates the boot ticket so that a
   * snapshot taken before this boot cannot carry the current ticket. Does not sign anything.
   */
  boot(): void {
    const t = this.readTicket();
    const next = (t ?? 0n) + 1n;
    this.processTicket = next;
    this.store.write(TICKET_FILE, toByte(next, 8));
    this.store.commit();
    this.initialised = true;
    this.restarted = true;
  }

  private readTicket(): bigint | null {
    const b = this.store.read(TICKET_FILE);
    if (!b || b.length !== 8) return null;
    return u64(b, 0);
  }

  private load(): { state: GuardState | null; corrupt: boolean } {
    const b = this.store.read(STATE_FILE);
    if (!b) return { state: null, corrupt: false };
    const s = decodeState(b);
    return { state: s, corrupt: s === null };
  }

  private findReservation(st: GuardState, digestXmss: Uint8Array, digestHt: Uint8Array): Reservation | null {
    for (const r of st.reservations) {
      if (r.kind === 0 && equalBytes(r.digest, digestXmss)) return r;
      if (r.kind === 1 && equalBytes(r.digest, digestHt)) return r;
    }
    return null;
  }

  hypertreeIndexFor(digestHt: Uint8Array): bigint {
    const h = this.suite.H(concatBytes(utf8("pq-leafguard/hypertree-index/v2"), this.htIndexKey, this.keyId, digestHt));
    const bits = BigInt(hypertreeIndexBits(this.htParams));
    let v = 0n;
    for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(h[i]!);
    return v >> (64n - bits);
  }

  /**
   * Signs a message. Returns signature bytes only after the reservation is durable.
   * `crashHook` in the store may throw between steps; callers treat that as power loss.
   */
  sign(message: Uint8Array): GuardSignature {
    if (!this.initialised) throw new Error("call initialise() or boot() first");
    const dX = this.digestFor(message, "xmss");
    const dH = this.digestFor(message, "hypertree");
    const { state, corrupt } = this.load();

    let reason: FallbackReason = "none";
    if (corrupt || state === null) reason = "state-corrupt";
    else if (!equalBytes(state.keyId, this.keyId)) reason = "state-corrupt";
    else if (!equalBytes(state.deviceId, this.cfg.deviceId)) reason = "device-mismatch";

    const counter = this.store.readCounter();
    if (state && reason === "none") {
      // I3: same digest already reserved -> deterministic re-sign on the same leaf/index.
      const prev = this.findReservation(state, dX, dH);
      if (prev) {
        if (prev.kind === 1) {
          this.events.push({ type: "resign", detail: `kind=1 index=${prev.index}` });
          return this.releaseHypertree(dH, prev.index, true, "none");
        }
        // Stateful XMSS re-sign (kind === 0) must still pass freshness checks and finish any
        // interrupted counter bump (counter + 1 === generation) before releasing the signature.
        if (counter !== null) {
          if (counter > state.generation) {
            reason = "rollback-counter";
          } else if (counter + 1n < state.generation) {
            reason = "anchor-behind";
          } else {
            if (counter + 1n === state.generation) {
              this.store.bumpCounter(state.generation);
            }
            this.events.push({ type: "resign", detail: `kind=0 index=${prev.index}` });
            return this.releaseXmss(dX, Number(prev.index), true);
          }
        } else {
          const ticket = this.readTicket();
          if (this.processTicket === null || ticket === null || ticket !== this.processTicket) {
            reason = "rollback-ticket";
          } else if (!this.cfg.allowStatefulWithoutCounter || this.restarted) {
            reason = "no-monotonic-anchor";
          } else {
            this.events.push({ type: "resign", detail: `kind=0 index=${prev.index}` });
            return this.releaseXmss(dX, Number(prev.index), true);
          }
        }
      }
      if (reason === "none" && state.fallback) reason = "already-fallback";
    }

    if (state && reason === "none") {
      if (counter !== null) {
        if (counter > state.generation) reason = "rollback-counter";
        else if (counter + 1n < state.generation) {
          // The anchor is further behind than a single crash between commit and bump can explain:
          // the anchor was reset or belongs to another device (e.g. restore onto a fresh device).
          reason = "anchor-behind";
        }
      } else {
        const ticket = this.readTicket();
        if (this.processTicket === null || ticket === null || ticket !== this.processTicket) reason = "rollback-ticket";
        else if (!this.cfg.allowStatefulWithoutCounter || this.restarted) reason = "no-monotonic-anchor";
      }
      if (reason === "none" && state.nextLeaf >= this.xmss.capacity) reason = "leaves-exhausted";
    }

    if (reason === "none" && state) {
      // Stateful path: reserve durably, then sign.
      const leaf = state.nextLeaf;
      const next: GuardState = {
        ...state,
        nextLeaf: leaf + 1,
        generation: state.generation + 1n,
        reservations: [...state.reservations, { kind: 0, index: BigInt(leaf), digest: dX }],
      };
      this.store.write(STATE_FILE, encodeState(next));
      this.rotateTicket();
      this.store.commit(); // durable reservation (I1)
      this.store.bumpCounter(next.generation);
      this.events.push({ type: "reserve", detail: `xmss leaf=${leaf}` });
      return this.releaseXmss(dX, leaf, false);
    }

    // Stateless fallback.
    this.events.push({ type: "fallback", detail: reason });
    const index = this.hypertreeIndexFor(dH);
    if (state && !corrupt && reason !== "device-mismatch") {
      const next: GuardState = {
        ...state,
        fallback: true,
        generation: state.generation + 1n > (counter ?? 0n) ? state.generation + 1n : (counter ?? 0n) + 1n,
        reservations: [...state.reservations, { kind: 1, index, digest: dH }],
      };
      this.store.write(STATE_FILE, encodeState(next));
      this.rotateTicket();
      this.store.commit();
      this.store.bumpCounter(next.generation);
    } else if (state && reason === "device-mismatch") {
      // Do not rewrite another device's state; sign statelessly without touching it.
    }
    return this.releaseHypertree(dH, index, false, reason);
  }

  private rotateTicket(): void {
    if (this.processTicket === null) return;
    const next = this.processTicket + 1n;
    this.processTicket = next;
    this.store.write(TICKET_FILE, toByte(next, 8));
  }

  private releaseXmss(digest: Uint8Array, leaf: number, reused: boolean): GuardSignature {
    const signature = this.xmss.sign(digest, leaf);
    this.events.push({ type: "release", detail: `xmss leaf=${leaf}` });
    return { kind: "xmss", leaf, digest, signature, encoded: encodeXmssSignature(signature), reused };
  }

  private releaseHypertree(digest: Uint8Array, index: bigint, reused: boolean, reason: FallbackReason): GuardSignature {
    const signature = this.hypertree.sign(digest, index);
    this.events.push({ type: "release", detail: `hypertree index=${index}` });
    return { kind: "hypertree", index, digest, signature, encoded: encodeHypertreeSignature(signature, this.htParams), reused, reason };
  }

  /** Read-only view of persisted state for tests and diagnostics. */
  inspect(): { fallback: boolean; nextLeaf: number; generation: bigint; reservations: number } | null {
    const { state } = this.load();
    if (!state) return null;
    return { fallback: state.fallback, nextLeaf: state.nextLeaf, generation: state.generation, reservations: state.reservations.length };
  }
}

export function keyIdHex(g: LeafGuard): string {
  return toHex(g.keyId);
}

export { Adrs };
