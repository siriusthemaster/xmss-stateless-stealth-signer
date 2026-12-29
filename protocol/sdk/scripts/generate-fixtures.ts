/** Generates cross-language fixtures: SDK signatures verified by the Solidity verifier. */
import * as fs from "node:fs";
import * as path from "node:path";
import { LeafGuard, SimDevice, toHex, fromHex, concatBytes, toByte } from "../src/index.ts";

const master = new Uint8Array(32).fill(0x42);
const device = new Uint8Array(32).fill(0x01);
const XMSS_H = 6;
const HT = { layerHeight: 3, layers: 4 };
const chainId = 31337n;

// Address the tests deploy the verifier at (first contract created by the default local anvil
// account on chain 31337). The README requires the caller context to bind both the chain id and the
// verifier address, so the fixture context is "erc8441-stealth-spend" || uint64(chainId) || verifier.
const verifier = "0x5fbdb2315678afecb367f032d93f642f64180aa3";
const context = concatBytes(new TextEncoder().encode("erc8441-stealth-spend"), toByte(chainId, 8), fromHex(verifier));

const dev = new SimDevice({ monotonicCounter: true });
const g = new LeafGuard(dev, { masterSeed: master, deviceId: device, xmssHeight: XMSS_H, hypertree: HT, context });
g.initialise();
const pk = g.publicKeys();

const enc = (b: Uint8Array) => toHex(b);
const xmss: unknown[] = [];
for (let i = 0; i < 4; i++) {
  const m = new TextEncoder().encode(`fixture-xmss-${i}`);
  const r = g.sign(m);
  if (r.kind !== "xmss") throw new Error("expected xmss");
  xmss.push({ message: enc(m), digest: enc(r.digest), leaf: r.leaf, wots: enc(r.signature.wots), authPath: r.signature.authPath.map(enc) });
}
// Force fallback by rolling the disk back.
const snap = dev.snapshotDisk();
g.sign(new TextEncoder().encode("burn"));
dev.restoreDisk(snap);
const ht: unknown[] = [];
for (let i = 0; i < 3; i++) {
  const m = new TextEncoder().encode(`fixture-ht-${i}`);
  const r = g.sign(m);
  if (r.kind !== "hypertree") throw new Error("expected hypertree " + r.kind);
  ht.push({
    message: enc(m),
    digest: enc(r.digest),
    index: r.index.toString(),
    wots: enc(concatBytes(...r.signature.layers.map((l) => l.wots))),
    authPaths: r.signature.layers.flatMap((l) => l.authPath.map(enc)),
  });
}
const out = {
  hash: "keccak256",
  xmssHeight: XMSS_H,
  htLayerHeight: HT.layerHeight,
  htLayers: HT.layers,
  chainId: Number(chainId),
  verifier,
  context: enc(context),
  keyId: enc(pk.keyId),
  xmssRoot: enc(pk.xmss.root),
  xmssPubSeed: enc(pk.xmss.pubSeed),
  htRoot: enc(pk.hypertree.root),
  htPubSeed: enc(pk.hypertree.pubSeed),
  xmss,
  hypertree: ht,
};
const json = JSON.stringify(out, null, 2) + "\n";
const target = path.join(import.meta.dirname, "../../contracts/test/fixtures/leafguard.json");
if (process.argv.includes("--check")) {
  const cur = fs.readFileSync(target, "utf8");
  if (cur !== json) {
    console.error("fixture mismatch");
    process.exit(1);
  }
  console.log("fixtures OK");
} else {
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, json);
  console.log("wrote", target);
}
