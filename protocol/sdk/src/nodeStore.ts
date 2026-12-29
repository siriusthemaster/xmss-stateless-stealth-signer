/**
 * Node.js file-backed durable store.
 *
 * A commit of several files is atomic across files through a write-ahead journal:
 *   1. all staged files are serialised into one journal, written to a temp file and fsynced;
 *   2. the temp journal is renamed to JOURNAL_FILE and the directory is fsynced (commit point);
 *   3. every file is written to its own temp file, fsynced and renamed into place;
 *   4. the directory is fsynced, the journal is unlinked and the directory is fsynced again.
 * A crash before step 2 leaves all old files; a crash after step 2 is rolled forward by
 * `recover()`, which the constructor runs, so readers always see either all old or all new files.
 * A commit of a single file skips the journal: one rename is already atomic.
 *
 * Importing this module is explicit; the derivation modules never import it.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";
import type { DurableStore } from "./storage.ts";

export const JOURNAL_FILE = ".commit.journal";
const JOURNAL_MAGIC = new TextEncoder().encode("LGJ1");

function fsyncDir(dir: string): void {
  const dfd = fs.openSync(dir, "r");
  try {
    fs.fsyncSync(dfd);
  } finally {
    fs.closeSync(dfd);
  }
}

function writeFileDurable(file: string, data: Uint8Array): void {
  const fd = fs.openSync(file, "w", 0o600);
  try {
    let off = 0;
    while (off < data.length) off += fs.writeSync(fd, data, off, data.length - off);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function checkName(name: string): void {
  if (name.length === 0 || name.length > 255 || name.includes("/") || name.includes("\\") || name.startsWith(".")) {
    throw new Error(`invalid store file name: ${JSON.stringify(name)}`);
  }
}

/** magic || u32 count || (u16 nameLen || name || u32 dataLen || data)* || sha256(previous bytes). */
export function encodeJournal(entries: ReadonlyMap<string, Uint8Array>): Uint8Array {
  const enc = new TextEncoder();
  const parts: Uint8Array[] = [JOURNAL_MAGIC];
  const u32 = (x: number) => {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, x);
    return b;
  };
  parts.push(u32(entries.size));
  for (const [name, data] of entries) {
    const n = enc.encode(name);
    const nl = new Uint8Array(2);
    new DataView(nl.buffer).setUint16(0, n.length);
    parts.push(nl, n, u32(data.length), data);
  }
  const body = Buffer.concat(parts);
  const digest = createHash("sha256").update(body).digest();
  return new Uint8Array(Buffer.concat([body, digest]));
}

/** Throws on any malformed or truncated journal: the store then fails closed instead of guessing. */
export function decodeJournal(buf: Uint8Array): Map<string, Uint8Array> {
  if (buf.length < JOURNAL_MAGIC.length + 4 + 32) throw new Error("commit journal truncated");
  const body = buf.subarray(0, buf.length - 32);
  const digest = createHash("sha256").update(body).digest();
  if (!Buffer.from(buf.subarray(buf.length - 32)).equals(digest)) throw new Error("commit journal checksum mismatch");
  for (let i = 0; i < JOURNAL_MAGIC.length; i++) {
    if (body[i] !== JOURNAL_MAGIC[i]) throw new Error("commit journal bad magic");
  }
  const dv = new DataView(body.buffer, body.byteOffset, body.byteLength);
  let off = JOURNAL_MAGIC.length;
  const need = (n: number) => {
    if (off + n > body.length) throw new Error("commit journal truncated");
  };
  need(4);
  const count = dv.getUint32(off);
  off += 4;
  const dec = new TextDecoder("utf-8", { fatal: true });
  const out = new Map<string, Uint8Array>();
  for (let i = 0; i < count; i++) {
    need(2);
    const nl = dv.getUint16(off);
    off += 2;
    need(nl);
    const name = dec.decode(body.subarray(off, off + nl));
    off += nl;
    checkName(name);
    need(4);
    const dl = dv.getUint32(off);
    off += 4;
    need(dl);
    out.set(name, body.slice(off, off + dl));
    off += dl;
  }
  if (off !== body.length) throw new Error("commit journal trailing bytes");
  return out;
}

export class NodeFileStore implements DurableStore {
  readonly dir: string;
  private staged = new Map<string, Uint8Array>();
  private counterFile: string | null;
  /** Test hook called before each durable step with a label; may throw to model power loss. */
  crashHook: ((point: string) => void) | null = null;

  /** counterPath should live on storage that snapshots of `dir` do not roll back, if any. */
  constructor(dir: string, counterPath: string | null = null) {
    this.dir = dir;
    this.counterFile = counterPath;
    fs.mkdirSync(dir, { recursive: true });
    this.recover();
  }

  /** Rolls forward a commit whose journal became durable before a crash. Idempotent. */
  recover(): void {
    const jpath = path.join(this.dir, JOURNAL_FILE);
    let buf: Uint8Array;
    try {
      buf = new Uint8Array(fs.readFileSync(jpath));
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return;
      throw e;
    }
    this.apply(decodeJournal(buf));
    fs.unlinkSync(jpath);
    fsyncDir(this.dir);
  }

  read(name: string): Uint8Array | null {
    checkName(name);
    const s = this.staged.get(name);
    if (s) return s.slice();
    try {
      return new Uint8Array(fs.readFileSync(path.join(this.dir, name)));
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw e;
    }
  }

  write(name: string, data: Uint8Array): void {
    checkName(name);
    this.staged.set(name, data.slice());
  }

  commit(): void {
    if (this.staged.size === 0) return;
    const entries = new Map(this.staged);
    if (entries.size === 1) {
      this.apply(entries);
    } else {
      const jpath = path.join(this.dir, JOURNAL_FILE);
      const jtmp = `${jpath}.tmp`;
      writeFileDurable(jtmp, encodeJournal(entries));
      this.crashHook?.("journal:before-rename");
      fs.renameSync(jtmp, jpath);
      fsyncDir(this.dir);
      this.crashHook?.("journal:durable");
      this.apply(entries);
      this.crashHook?.("journal:before-unlink");
      fs.unlinkSync(jpath);
      fsyncDir(this.dir);
    }
    this.staged.clear();
  }

  private apply(entries: ReadonlyMap<string, Uint8Array>): void {
    let i = 0;
    for (const [name, data] of entries) {
      const tmp = path.join(this.dir, `.${name}.tmp`);
      writeFileDurable(tmp, data);
      this.crashHook?.(`apply:${i}`);
      fs.renameSync(tmp, path.join(this.dir, name));
      i++;
    }
    fsyncDir(this.dir);
  }

  readCounter(): bigint | null {
    if (!this.counterFile) return null;
    try {
      return BigInt(fs.readFileSync(this.counterFile, "utf8").trim());
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return 0n;
      throw e;
    }
  }

  bumpCounter(to: bigint): void {
    if (!this.counterFile) return;
    const cur = this.readCounter() ?? 0n;
    if (to <= cur) return;
    const tmp = `${this.counterFile}.tmp`;
    writeFileDurable(tmp, new TextEncoder().encode(to.toString()));
    this.crashHook?.("counter:before-rename");
    fs.renameSync(tmp, this.counterFile);
    fsyncDir(path.dirname(this.counterFile));
  }
}
