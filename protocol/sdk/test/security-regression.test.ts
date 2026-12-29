import { test } from "node:test";
import assert from "node:assert/strict";
import { LeafGuard } from "../src/leafGuard.ts";
import { SimDevice } from "../src/storage.ts";
import { utf8 } from "../src/bytes.ts";

const SMALL_HT = { layerHeight: 3, layers: 4 };

function makeSeed(tag: number): Uint8Array {
  const s = new Uint8Array(32);
  s[0] = tag;
  s[31] = tag ^ 0xa5;
  return s;
}

function makeConfig(seedTag = 0x51) {
  return {
    masterSeed: makeSeed(seedTag),
    deviceId: makeSeed(0xd1),
    xmssHeight: 4,
    hypertree: SMALL_HT,
    context: utf8("leafguard-security-regression"),
  };
}

test("crash before bumpCounter + retry + snapshot rollback must not double-sign one XMSS leaf", () => {
  const cfg = makeConfig();
  const dev = new SimDevice({ monotonicCounter: true });
  const g0 = new LeafGuard(dev, cfg);
  g0.initialise();

  // Snapshot S0 at generation g = 1, counter = 1, nextLeaf = 0.
  const snapS0 = dev.snapshotDisk();
  assert.equal(dev.readCounter(), 1n);

  // Sign A: durably commits generation 2 with reservation for A on leaf 0, then crashes before bumpCounter.
  dev.crashHook = (point: string) => {
    if (point === "counter:before") throw new Error("POWER_LOSS_BEFORE_COUNTER");
  };
  assert.throws(() => g0.sign(utf8("message-A")), /POWER_LOSS_BEFORE_COUNTER/);
  dev.crashHook = null;
  assert.equal(dev.readCounter(), 1n);

  // Reboot and retry A: must advance the monotonic counter to generation 2 before releasing leaf 0.
  const g1 = new LeafGuard(dev, cfg);
  g1.boot();
  const sigA = g1.sign(utf8("message-A"));
  assert.equal(sigA.kind, "xmss");
  assert.equal(sigA.leaf, 0);
  assert.equal(sigA.reused, true);
  assert.equal(dev.readCounter(), 2n);

  // Restore snapshot S0 (generation 1) while counter is 2: must detect rollback and use hypertree fallback.
  dev.restoreDisk(snapS0);
  const g2 = new LeafGuard(dev, cfg);
  g2.boot();
  const sigB = g2.sign(utf8("message-B"));
  assert.equal(sigB.kind, "hypertree", "rollback after retry must not reuse XMSS leaf 0 for message-B");
  assert.equal(sigB.reason, "rollback-counter");
});

test("re-sign with anchor-behind must not bump counter or release XMSS leaf", () => {
  const cfg = makeConfig();
  const dev = new SimDevice({ monotonicCounter: true });
  const g0 = new LeafGuard(dev, cfg);
  g0.initialise();
  g0.sign(utf8("m0"));
  g0.sign(utf8("m1"));
  const snapLate = dev.snapshotDisk(); // generation = 3, has reservation for m1 on leaf 1

  // Simulate restoring late disk snapshot onto a fresh device whose anchor counter is behind (0).
  const freshDev = new SimDevice({ monotonicCounter: true });
  freshDev.restoreDisk(snapLate);
  assert.equal(freshDev.readCounter(), 0n);

  const g1 = new LeafGuard(freshDev, cfg);
  g1.boot();
  const sig = g1.sign(utf8("m1"));
  assert.equal(sig.kind, "hypertree", "anchor-behind must fall back to hypertree even on re-sign");
  assert.equal(sig.reason, "anchor-behind");
});

test("hypertree index uses secret keyed PRF (unpredictable from public keyId and digest, deterministic per key)", () => {
  const devA = new SimDevice({ monotonicCounter: true });
  const devB = new SimDevice({ monotonicCounter: true });
  const gA1 = new LeafGuard(devA, makeConfig(0x11));
  const gA2 = new LeafGuard(devA, makeConfig(0x11));
  const gB = new LeafGuard(devB, makeConfig(0x22));

  const digest = utf8("0123456789abcdef0123456789abcdef");
  assert.equal(gA1.hypertreeIndexFor(digest), gA2.hypertreeIndexFor(digest));
  let diffs = 0;
  for (let i = 0; i < 16; i++) {
    const d = utf8(`chosen-message-candidate-${i.toString().padStart(7, "0")}`);
    if (gA1.hypertreeIndexFor(d) !== gB.hypertreeIndexFor(d)) diffs++;
  }
  assert.ok(diffs > 0, "hypertree index must depend on secret PRF key derived from masterSeed");
});
