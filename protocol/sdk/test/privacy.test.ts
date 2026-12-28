import { test } from "node:test";
import assert from "node:assert/strict";
import { LeafGuard, SimDevice, deriveStealthId, viewCommitment, checkStealthId, stealthSpendMessage } from "../src/index.ts";

/**
 * Privacy rule: deriving a stealth identifier, a key id or a guard signature must perform
 * 0 outbound calls and 0 writes through fetch, storage, IndexedDB, WebSocket or clipboard.
 */
type Counter = { calls: number; writes: number };

function installSpies(): { counters: Record<string, Counter>; restore: () => void } {
  const counters: Record<string, Counter> = {};
  const g = globalThis as Record<string, unknown>;
  const saved = new Map<string, { had: boolean; value: unknown }>();
  const names = ["fetch", "localStorage", "sessionStorage", "indexedDB", "WebSocket", "navigator", "XMLHttpRequest"];
  for (const n of names) saved.set(n, { had: n in g, value: g[n] });
  const set = (n: string, v: unknown) => Object.defineProperty(g, n, { value: v, configurable: true, writable: true });

  const mk = (name: string) => (counters[name] = { calls: 0, writes: 0 });
  const fetchC = mk("fetch");
  set("fetch", (..._args: unknown[]) => {
    fetchC.calls++;
    return Promise.reject(new Error("fetch disabled in privacy test"));
  });
  const storageSpy = (name: string) => {
    const c = mk(name);
    return {
      getItem: () => {
        c.calls++;
        return null;
      },
      setItem: () => {
        c.writes++;
      },
      removeItem: () => {
        c.writes++;
      },
      clear: () => {
        c.writes++;
      },
    };
  };
  set("localStorage", storageSpy("localStorage"));
  set("sessionStorage", storageSpy("sessionStorage"));
  const idb = mk("indexedDB");
  set("indexedDB", {
    open: () => {
      idb.calls++;
      return {};
    },
    deleteDatabase: () => {
      idb.writes++;
      return {};
    },
  });
  const ws = mk("WebSocket");
  set("WebSocket", class {
    constructor() {
      ws.calls++;
    }
    send() {
      ws.writes++;
    }
  });
  const xhr = mk("XMLHttpRequest");
  set("XMLHttpRequest", class {
    constructor() {
      xhr.calls++;
    }
    open() {
      xhr.calls++;
    }
    send() {
      xhr.writes++;
    }
  });
  const clip = mk("clipboard");
  set("navigator", {
    clipboard: {
      writeText: async () => {
        clip.writes++;
      },
      write: async () => {
        clip.writes++;
      },
      readText: async () => {
        clip.calls++;
        return "";
      },
    },
    sendBeacon: () => {
      clip.calls++;
      return true;
    },
  });
  const restore = () => {
    for (const [n, s] of saved) {
      if (s.had) Object.defineProperty(g, n, { value: s.value, configurable: true, writable: true });
      else delete g[n];
    }
  };
  return { counters, restore };
}

test("privacy: stealth derivation and key id computation make 0 outbound calls and 0 writes", () => {
  const { counters, restore } = installSpies();
  try {
    const viewSeed = new Uint8Array(32).fill(3);
    const senderSeed = new Uint8Array(32).fill(4);
    const keyId = new Uint8Array(32).fill(5);
    const meta = { keyId, viewCommit: viewCommitment(viewSeed) };
    const { stealthId } = deriveStealthId(meta, senderSeed);
    assert.equal(checkStealthId(meta, senderSeed, stealthId), true);
    stealthSpendMessage(stealthId, 1n, new Uint8Array(32).fill(6));

    const dev = new SimDevice({ monotonicCounter: true });
    const guard = new LeafGuard(dev, {
      masterSeed: new Uint8Array(32).fill(9),
      deviceId: new Uint8Array(32).fill(1),
      xmssHeight: 3,
      hypertree: { layerHeight: 3, layers: 4 },
    });
    assert.equal(guard.publicKeys().keyId.length, 32);
    guard.digestFor(stealthId, "xmss");
  } finally {
    restore();
  }
  for (const [name, c] of Object.entries(counters)) {
    assert.equal(c.calls, 0, `${name} calls`);
    assert.equal(c.writes, 0, `${name} writes`);
  }
});

test("privacy: derivation modules import no I/O, network or storage module", async () => {
  const fs = await import("node:fs");
  for (const f of ["derive.ts", "hashsig.ts", "bytes.ts", "qrframe.ts", "leafGuard.ts"]) {
    const src = fs.readFileSync(new URL(`../src/${f}`, import.meta.url), "utf8");
    assert.doesNotMatch(src, /from\s+["']node:(fs|net|http|https|dgram|tls)/, f);
    assert.doesNotMatch(src, /\bfetch\s*\(|XMLHttpRequest|indexedDB|WebSocket|clipboard|localStorage/, f);
  }
});
