import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { NodeFileStore, JOURNAL_FILE, encodeJournal, decodeJournal } from "../src/nodeStore.ts";
import { LeafGuard, STATE_FILE, TICKET_FILE } from "../src/leafGuard.ts";
import { utf8 } from "../src/bytes.ts";

class PowerLoss extends Error {}

function tmpDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "leafguard-store-"));
}

function txt(store: NodeFileStore, name: string): string | null {
  const b = store.read(name);
  return b ? new TextDecoder().decode(b) : null;
}

/** Commits a=old,b=old, then tries a=new,b=new with a power loss at `point`, then reopens. */
function crashAt(point: string): { reopened: NodeFileStore; dir: string } {
  const dir = tmpDir();
  const s = new NodeFileStore(dir);
  s.write("a", utf8("old-a"));
  s.write("b", utf8("old-b"));
  s.commit();
  s.write("a", utf8("new-a"));
  s.write("b", utf8("new-b"));
  s.crashHook = (p) => {
    if (p === point) throw new PowerLoss(p);
  };
  assert.throws(() => s.commit(), PowerLoss);
  return { reopened: new NodeFileStore(dir), dir };
}

test("multi-file commit: power loss before the journal is durable keeps every old file", () => {
  const { reopened, dir } = crashAt("journal:before-rename");
  assert.equal(txt(reopened, "a"), "old-a");
  assert.equal(txt(reopened, "b"), "old-b");
  assert.equal(fs.existsSync(path.join(dir, JOURNAL_FILE)), false);
});

for (const point of ["journal:durable", "apply:0", "apply:1", "journal:before-unlink"]) {
  test(`multi-file commit: power loss at ${point} is rolled forward to every new file`, () => {
    const { reopened, dir } = crashAt(point);
    assert.equal(txt(reopened, "a"), "new-a");
    assert.equal(txt(reopened, "b"), "new-b");
    assert.equal(fs.existsSync(path.join(dir, JOURNAL_FILE)), false);
  });
}

test("multi-file commit: never exposes a mix of old and new files at any crash point", () => {
  const points = ["journal:before-rename", "journal:durable", "apply:0", "apply:1", "journal:before-unlink"];
  for (const p of points) {
    const { reopened } = crashAt(p);
    const a = txt(reopened, "a");
    const b = txt(reopened, "b");
    assert.ok((a === "old-a" && b === "old-b") || (a === "new-a" && b === "new-b"), `${p}: a=${a} b=${b}`);
  }
});

test("a corrupted commit journal makes the store fail closed", () => {
  const dir = tmpDir();
  const j = encodeJournal(new Map([["a", utf8("x")], ["b", utf8("y")]]));
  j[j.length - 40] = (j[j.length - 40] ?? 0) ^ 0x01;
  fs.writeFileSync(path.join(dir, JOURNAL_FILE), j);
  assert.throws(() => new NodeFileStore(dir), /checksum/);
  const t = encodeJournal(new Map([["a", utf8("x")]])).subarray(0, 10);
  fs.writeFileSync(path.join(dir, JOURNAL_FILE), t);
  assert.throws(() => new NodeFileStore(dir), /truncated/);
});

test("journal encoding round-trips and rejects unsafe file names", () => {
  const m = new Map([["leafguard.state", new Uint8Array([1, 2, 3])], ["leafguard.ticket", new Uint8Array(0)]]);
  const back = decodeJournal(encodeJournal(m));
  assert.deepEqual([...back.keys()], [...m.keys()]);
  for (const [k, v] of m) assert.deepEqual(back.get(k), v);
  assert.throws(() => decodeJournal(encodeJournal(new Map([["../escape", utf8("x")]]))), /invalid store file name/);
  const s = new NodeFileStore(tmpDir());
  for (const bad of ["", ".hidden", "a/b", "a\\b"]) assert.throws(() => s.write(bad, utf8("x")), /invalid store file name/);
});

test("leaf guard on the file store: power loss between state and ticket renames recovers both", () => {
  const dir = tmpDir();
  const cfg = {
    masterSeed: new Uint8Array(32).fill(0x33),
    deviceId: new Uint8Array(32).fill(0x44),
    xmssHeight: 4,
    hypertree: { layerHeight: 3, layers: 4 },
    context: utf8("leafguard-file-store"),
  };
  const counter = path.join(tmpDir(), "counter");
  const s0 = new NodeFileStore(dir, counter);
  const g0 = new LeafGuard(s0, cfg);
  g0.initialise();
  const stateBefore = s0.read(STATE_FILE)!;
  const ticketBefore = s0.read(TICKET_FILE)!;
  s0.crashHook = (p) => {
    if (p === "apply:1") throw new PowerLoss(p);
  };
  assert.throws(() => g0.sign(utf8("message")), PowerLoss);

  const s1 = new NodeFileStore(dir, counter);
  const stateAfter = s1.read(STATE_FILE)!;
  const ticketAfter = s1.read(TICKET_FILE)!;
  assert.notDeepEqual(stateAfter, stateBefore, "reservation made durable");
  assert.notDeepEqual(ticketAfter, ticketBefore, "ticket rotated together with the reservation");
  assert.equal(fs.existsSync(path.join(dir, JOURNAL_FILE)), false);
});

test("external counter file is monotonic and survives a reopen", () => {
  const counter = path.join(tmpDir(), "counter");
  const s = new NodeFileStore(tmpDir(), counter);
  assert.equal(s.readCounter(), 0n);
  s.bumpCounter(5n);
  s.bumpCounter(3n);
  assert.equal(s.readCounter(), 5n);
  assert.equal(new NodeFileStore(tmpDir(), counter).readCounter(), 5n);
});
