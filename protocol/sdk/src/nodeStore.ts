/**
 * Node.js file-backed durable store: write temp file, fsync, rename, fsync directory.
 * Importing this module is explicit; the derivation modules never import it.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import type { DurableStore } from "./storage.ts";

export class NodeFileStore implements DurableStore {
  readonly dir: string;
  private staged = new Map<string, Uint8Array>();
  private counterFile: string | null;

  /** counterPath should live on storage that snapshots of `dir` do not roll back, if any. */
  constructor(dir: string, counterPath: string | null = null) {
    this.dir = dir;
    this.counterFile = counterPath;
    fs.mkdirSync(dir, { recursive: true });
  }

  read(name: string): Uint8Array | null {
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
    this.staged.set(name, data.slice());
  }

  commit(): void {
    const renamed: string[] = [];
    for (const [name, data] of this.staged) {
      const tmp = path.join(this.dir, `.${name}.tmp`);
      const fd = fs.openSync(tmp, "w", 0o600);
      try {
        fs.writeSync(fd, data);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      fs.renameSync(tmp, path.join(this.dir, name));
      renamed.push(name);
    }
    if (renamed.length > 0) {
      const dfd = fs.openSync(this.dir, "r");
      try {
        fs.fsyncSync(dfd);
      } finally {
        fs.closeSync(dfd);
      }
    }
    this.staged.clear();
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
    const fd = fs.openSync(tmp, "w", 0o600);
    try {
      fs.writeSync(fd, to.toString());
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, this.counterFile);
  }
}
