import { test } from "node:test";
import assert from "node:assert/strict";
import {
  HashSuite, XmssTree, Hypertree, verifyXmss, verifyHypertree, encodeXmssSignature, decodeXmssSignature,
  encodeHypertreeSignature, decodeHypertreeSignature, SimDevice, LeafGuard, SimulatedCrash,
  encodeQrPayload, decodeQrPayload, QrPayloadType, decodeFrame, crc32, Prng, toHex,
} from "../src/index.ts";

const seed = new Uint8Array(32).fill(7);
const dev = (n: number) => new Uint8Array(32).fill(n);
const msg = (n: number) => new TextEncoder().encode(`message-${n}`);
const HT = { layerHeight: 3, layers: 4 }; // 12-bit index space, fast for unit tests

test("WOTS+/XMSS sign and verify, tamper fails (keccak256 and sha256)", () => {
  for (const h of ["keccak256", "sha256"] as const) {
    const t = new XmssTree(seed, 4, h);
    const pk = t.publicKey();
    const suite = new HashSuite(h);
    const d = suite.H(msg(1));
    const sig = t.sign(d, 5);
    assert.equal(verifyXmss(suite, pk, d, sig, 4), true);
    assert.equal(verifyXmss(suite, pk, suite.H(msg(2)), sig, 4), false);
    const bad = { ...sig, index: 6 };
    assert.equal(verifyXmss(suite, pk, d, bad, 4), false);
    const enc = encodeXmssSignature(sig);
    const dec = decodeXmssSignature(enc, 4);
    assert.equal(verifyXmss(suite, pk, d, dec, 4), true);
    const tampered = enc.slice();
    tampered[100] = tampered[100]! ^ 1;
    assert.equal(verifyXmss(suite, pk, d, decodeXmssSignature(tampered, 4), 4), false);
  }
});

test("hypertree sign, encode, verify, wrong index fails", () => {
  const ht = new Hypertree(seed, HT);
  const pk = ht.publicKey();
  const suite = new HashSuite("keccak256");
  const d = suite.H(msg(3));
  const sig = ht.sign(d, 777n);
  assert.equal(verifyHypertree(suite, pk, d, sig, HT), true);
  const dec = decodeHypertreeSignature(encodeHypertreeSignature(sig, HT), HT);
  assert.equal(verifyHypertree(suite, pk, d, dec, HT), true);
  assert.equal(verifyHypertree(suite, pk, d, { ...dec, index: 778n }, HT), false);
});

test("keccak256 XMSS differs from sha256 XMSS for same seed", () => {
  const a = new XmssTree(seed, 3, "keccak256").publicKey();
  const b = new XmssTree(seed, 3, "sha256").publicKey();
  assert.notEqual(toHex(a.root), toHex(b.root));
});

function guard(store: SimDevice, deviceId = dev(1), extra = {}) {
  return new LeafGuard(store, { masterSeed: seed, deviceId, xmssHeight: 4, hypertree: HT, ...extra });
}

test("stateful signing advances leaves monotonically with a counter", () => {
  const s = new SimDevice({ monotonicCounter: true });
  const g = guard(s);
  g.initialise();
  const leaves: number[] = [];
  for (let i = 0; i < 5; i++) {
    const r = g.sign(msg(i));
    assert.equal(r.kind, "xmss");
    if (r.kind === "xmss") leaves.push(r.leaf);
  }
  assert.deepEqual(leaves, [0, 1, 2, 3, 4]);
  const again = g.sign(msg(2));
  assert.equal(again.kind, "xmss");
  if (again.kind === "xmss") assert.equal(again.leaf, 2);
  assert.equal(again.reused, true);
  assert.equal(g.inspect()!.nextLeaf, 5);
});

test("reservation is durable before signature release (crash after commit burns leaf)", () => {
  const s = new SimDevice({ monotonicCounter: true });
  const g = guard(s);
  g.initialise();
  g.sign(msg(0));
  let armed = true;
  s.crashHook = (p) => {
    if (armed && p === "commit:after") {
      armed = false;
      throw new SimulatedCrash(p);
    }
  };
  assert.throws(() => g.sign(msg(1)), SimulatedCrash);
  s.crashHook = null;
  s.powerLoss();
  assert.equal(g.inspect()!.nextLeaf, 2, "leaf 1 reserved even though signature never released");
  const r = g.sign(msg(1));
  assert.equal(r.kind, "xmss");
  if (r.kind === "xmss") assert.equal(r.leaf, 1, "retry of same message re-uses its own reserved leaf");
  const r2 = g.sign(msg(2));
  if (r2.kind === "xmss") assert.equal(r2.leaf, 2);
});

test("crash before commit leaves state unchanged", () => {
  const s = new SimDevice({ monotonicCounter: true });
  const g = guard(s);
  g.initialise();
  s.crashHook = (p) => {
    if (p === "commit:before") throw new SimulatedCrash(p);
  };
  assert.throws(() => g.sign(msg(1)), SimulatedCrash);
  s.crashHook = null;
  s.powerLoss();
  assert.equal(g.inspect()!.nextLeaf, 0);
});

test("disk rollback detected by external monotonic counter -> stateless fallback", () => {
  const s = new SimDevice({ monotonicCounter: true });
  const g = guard(s);
  g.initialise();
  g.sign(msg(0));
  const snap = s.snapshotDisk();
  const a = g.sign(msg(1));
  assert.equal(a.kind, "xmss");
  s.restoreDisk(snap);
  const b = g.sign(msg(2));
  assert.equal(b.kind, "hypertree");
  if (b.kind === "hypertree") assert.equal(b.reason, "rollback-counter");
  const c = g.sign(msg(3));
  assert.equal(c.kind, "hypertree");
});

test("same-process snapshot rollback without counter detected by boot ticket", () => {
  const s = new SimDevice();
  const g = guard(s, dev(1), { allowStatefulWithoutCounter: true });
  g.initialise();
  g.sign(msg(0));
  const snap = s.snapshotDisk();
  assert.equal(g.sign(msg(1)).kind, "xmss");
  s.restoreDisk(snap);
  const b = g.sign(msg(2));
  assert.equal(b.kind, "hypertree");
  if (b.kind === "hypertree") assert.equal(b.reason, "rollback-ticket");
});

test("no monotonic anchor defaults to stateless fallback", () => {
  const s = new SimDevice();
  const g = guard(s);
  g.initialise();
  const r = g.sign(msg(0));
  assert.equal(r.kind, "hypertree");
  if (r.kind === "hypertree") assert.equal(r.reason, "no-monotonic-anchor");
});

test("multi-device restore: second device id -> stateless fallback, deterministic per message", () => {
  const s = new SimDevice({ monotonicCounter: true });
  const g = guard(s);
  g.initialise();
  g.sign(msg(0));
  const a = s.cloneForNewDevice();
  const b = s.cloneForNewDevice();
  const ga = guard(a, dev(2));
  const gb = guard(b, dev(3));
  ga.boot();
  gb.boot();
  const ra = ga.sign(msg(5));
  const rb = gb.sign(msg(5));
  assert.equal(ra.kind, "hypertree");
  assert.equal(rb.kind, "hypertree");
  if (ra.kind === "hypertree") assert.equal(ra.reason, "device-mismatch");
  assert.equal(toHex(ra.encoded), toHex(rb.encoded));
});

test("leaf exhaustion falls back to hypertree", () => {
  const s = new SimDevice({ monotonicCounter: true });
  const g = guard(s);
  g.initialise();
  for (let i = 0; i < 16; i++) assert.equal(g.sign(msg(i)).kind, "xmss");
  const r = g.sign(msg(99));
  assert.equal(r.kind, "hypertree");
  if (r.kind === "hypertree") assert.equal(r.reason, "leaves-exhausted");
});

test("corrupt state falls back instead of signing statefully", () => {
  const s = new SimDevice({ monotonicCounter: true });
  const g = guard(s);
  g.initialise();
  const raw = s.read("leafguard.state");
  assert.ok(raw);
  raw[20] = raw[20]! ^ 0xff;
  s.disk.set("leafguard.state", raw);
  const r = g.sign(msg(1));
  assert.equal(r.kind, "hypertree");
  if (r.kind === "hypertree") assert.equal(r.reason, "state-corrupt");
});

test("guard signatures verify under the guard public keys", () => {
  const s = new SimDevice({ monotonicCounter: true });
  const g = guard(s);
  g.initialise();
  const pk = g.publicKeys();
  const r = g.sign(msg(1));
  assert.equal(r.kind, "xmss");
  if (r.kind === "xmss") assert.equal(verifyXmss(g.suite, pk.xmss, r.digest, r.signature, 4), true);
  s.restoreDisk(s.snapshotDisk());
  const t = new SimDevice();
  const g2 = guard(t);
  g2.initialise();
  const r2 = g2.sign(msg(1));
  if (r2.kind === "hypertree") assert.equal(verifyHypertree(g2.suite, pk.hypertree, r2.digest, r2.signature, HT), true);
});

test("QR framing round trip, out of order, duplicates, corruption and mixing", () => {
  const prng = new Prng(42);
  const payload = prng.bytes(5000);
  const frames = encodeQrPayload(QrPayloadType.XmssSignature, payload, { chunkBytes: 300 });
  assert.ok(frames.length > 10);
  const shuffled = frames.slice().reverse().concat(frames[0]!);
  const dec = decodeQrPayload(shuffled);
  assert.equal(toHex(dec.payload), toHex(payload));
  assert.equal(dec.type, QrPayloadType.XmssSignature);
  assert.throws(() => decodeQrPayload(frames.slice(1)), /missing chunks/);
  const bad = frames.slice();
  const f = bad[2]!;
  bad[2] = f.slice(0, 10) + (f[10] === "A" ? "B" : "A") + f.slice(11);
  assert.throws(() => decodeQrPayload(bad));
  const other = encodeQrPayload(QrPayloadType.HypertreeSignature, payload, { chunkBytes: 300 });
  assert.throws(() => decodeQrPayload([frames[0]!, other[1]!]), /mixed transfers/);
  const otherPayload = encodeQrPayload(QrPayloadType.XmssSignature, prng.bytes(5000), { chunkBytes: 300 });
  assert.throws(() => decodeQrPayload([frames[0]!, ...otherPayload.slice(1)]));
  const fr = decodeFrame(frames[1]!);
  assert.equal(fr.chunkIndex, 1);
  assert.equal(crc32(new TextEncoder().encode("123456789")), 0xcbf43926);
});

test("QR empty payload", () => {
  const frames = encodeQrPayload(QrPayloadType.Checkpoint, new Uint8Array(0));
  assert.equal(decodeQrPayload(frames).payload.length, 0);
});

test("rollback followed by restart without counter falls back even with allowStatefulWithoutCounter", () => {
  const s = new SimDevice();
  const g = guard(s, dev(1), { allowStatefulWithoutCounter: true });
  g.initialise();
  assert.equal(g.sign(msg(0)).kind, "xmss");
  const snap = s.snapshotDisk();
  const a = g.sign(msg(1));
  assert.equal(a.kind, "xmss");
  if (a.kind === "xmss") assert.equal(a.leaf, 1);
  // disk snapshot restored, then the process restarts (boot ticket on disk is rewound too)
  s.restoreDisk(snap);
  const g2 = guard(s, dev(1), { allowStatefulWithoutCounter: true });
  g2.boot();
  const b = g2.sign(msg(2));
  assert.equal(b.kind, "hypertree");
  if (b.kind === "hypertree") assert.equal(b.reason, "no-monotonic-anchor");
});

test("restart without counter uses stateless fallback; with counter stateful signing continues", () => {
  const s = new SimDevice();
  const g = guard(s, dev(1), { allowStatefulWithoutCounter: true });
  g.initialise();
  assert.equal(g.sign(msg(0)).kind, "xmss");
  const g2 = guard(s, dev(1), { allowStatefulWithoutCounter: true });
  g2.boot();
  assert.equal(g2.sign(msg(1)).kind, "hypertree");

  const c = new SimDevice({ monotonicCounter: true });
  const h = guard(c);
  h.initialise();
  assert.equal(h.sign(msg(0)).kind, "xmss");
  const h2 = guard(c);
  h2.boot();
  const r = h2.sign(msg(1));
  assert.equal(r.kind, "xmss");
  if (r.kind === "xmss") assert.equal(r.leaf, 1);
});
