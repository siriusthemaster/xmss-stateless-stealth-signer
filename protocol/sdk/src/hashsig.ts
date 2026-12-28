/**
 * Hash-based signatures: WOTS+, XMSS trees and an XMSS^MT hypertree, following the structure of
 * RFC 8391 (XMSS) sections 3 and 4 with Keccak-256 (default) or SHA-256 as the hash function.
 *
 *   F(KEY, M)   = Hash(toByte(0, 32) || KEY || M)          M: n bytes
 *   H(KEY, M)   = Hash(toByte(1, 32) || KEY || M)          M: 2n bytes
 *   H_msg(K, M) = Hash(toByte(2, 32) || K || M)
 *   PRF(KEY, M) = Hash(toByte(3, 32) || KEY || M)          M: 32-byte ADRS
 *   PRF_kg(K, M)= Hash(toByte(4, 32) || KEY || M)
 *
 * n = 32, w = 16, len = 67 for WOTS+.
 *
 * ADRS (32 bytes, RFC 8391 layout):
 *   [0..4)   layer address
 *   [4..12)  tree address
 *   [12..16) type (0 = OTS hash, 1 = L-tree, 2 = hash tree)
 *   [16..20) OTS address / L-tree address / padding
 *   [20..24) chain address / tree height
 *   [24..28) hash address / tree index
 *   [28..32) keyAndMask
 *
 * Key derivation (domain separated per purpose and per hash function):
 *   SK_SEED  = Hash("pq-leafguard/<hash>/sk-seed/v1"  || masterSeed)
 *   SK_PRF   = Hash("pq-leafguard/<hash>/sk-prf/v1"   || masterSeed)
 *   PUB_SEED = Hash("pq-leafguard/<hash>/pub-seed/v1" || masterSeed)
 *
 * STATEFUL RULE: every (layer, tree, ots) WOTS+ key pair MUST sign at most one distinct digest.
 */
import { keccak_256 } from "@noble/hashes/sha3.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, toByte, utf8, xorBytes, equalBytes } from "./bytes.ts";

export type HashName = "keccak256" | "sha256";
export const N = 32;
export const WOTS_W = 16;
export const WOTS_LEN1 = 64;
export const WOTS_LEN2 = 3;
export const WOTS_LEN = 67;
export const WOTS_SIG_BYTES = WOTS_LEN * N;

export type HashFn = (data: Uint8Array) => Uint8Array;

export function hashFn(name: HashName): HashFn {
  return name === "keccak256" ? (d) => keccak_256(d) : (d) => sha256(d);
}

export class Adrs {
  b = new Uint8Array(32);
  clone(): Adrs {
    const a = new Adrs();
    a.b.set(this.b);
    return a;
  }
  setU32(off: number, v: number): void {
    this.b[off] = (v >>> 24) & 0xff;
    this.b[off + 1] = (v >>> 16) & 0xff;
    this.b[off + 2] = (v >>> 8) & 0xff;
    this.b[off + 3] = v & 0xff;
  }
  getU32(off: number): number {
    return ((this.b[off]! << 24) | (this.b[off + 1]! << 16) | (this.b[off + 2]! << 8) | this.b[off + 3]!) >>> 0;
  }
  setLayer(v: number) { this.setU32(0, v); }
  setTree(v: bigint) {
    for (let i = 0; i < 8; i++) this.b[11 - i] = Number((v >> BigInt(8 * i)) & 0xffn);
  }
  /** Sets type and clears the type-specific words and keyAndMask (RFC 8391 setType). */
  setType(t: number) {
    this.setU32(12, t);
    this.b.fill(0, 16, 32);
  }
  setOts(v: number) { this.setU32(16, v); }
  setLtree(v: number) { this.setU32(16, v); }
  setChain(v: number) { this.setU32(20, v); }
  setTreeHeight(v: number) { this.setU32(20, v); }
  setHash(v: number) { this.setU32(24, v); }
  setTreeIndex(v: number) { this.setU32(24, v); }
  getTreeIndex(): number { return this.getU32(24); }
  setKeyAndMask(v: number) { this.setU32(28, v); }
}

export interface Seeds {
  skSeed: Uint8Array;
  skPrf: Uint8Array;
  pubSeed: Uint8Array;
}

export class HashSuite {
  readonly name: HashName;
  readonly H: HashFn;
  constructor(name: HashName) {
    this.name = name;
    this.H = hashFn(name);
  }
  private pad(i: number): Uint8Array {
    return toByte(i, 32);
  }
  F(key: Uint8Array, m: Uint8Array): Uint8Array {
    return this.H(concatBytes(this.pad(0), key, m));
  }
  H2(key: Uint8Array, m: Uint8Array): Uint8Array {
    return this.H(concatBytes(this.pad(1), key, m));
  }
  Hmsg(key: Uint8Array, m: Uint8Array): Uint8Array {
    return this.H(concatBytes(this.pad(2), key, m));
  }
  PRF(key: Uint8Array, adrs: Adrs): Uint8Array {
    return this.H(concatBytes(this.pad(3), key, adrs.b));
  }
  PRFkg(key: Uint8Array, adrs: Adrs): Uint8Array {
    return this.H(concatBytes(this.pad(4), key, adrs.b));
  }
  deriveSeeds(masterSeed: Uint8Array): Seeds {
    if (masterSeed.length !== 32) throw new Error("masterSeed must be 32 bytes");
    const d = (label: string) => this.H(concatBytes(utf8(`pq-leafguard/${this.name}/${label}/v1`), masterSeed));
    return { skSeed: d("sk-seed"), skPrf: d("sk-prf"), pubSeed: d("pub-seed") };
  }

  // ---------- WOTS+ ----------
  private chain(x: Uint8Array, start: number, steps: number, seed: Uint8Array, adrs: Adrs): Uint8Array {
    let tmp = x;
    for (let i = start; i < start + steps && i < WOTS_W; i++) {
      adrs.setHash(i);
      adrs.setKeyAndMask(0);
      const key = this.PRF(seed, adrs);
      adrs.setKeyAndMask(1);
      const bm = this.PRF(seed, adrs);
      tmp = this.F(key, xorBytes(tmp, bm));
    }
    return tmp;
  }

  /** base_w for w = 16: each byte yields two digits, high nibble first. */
  private baseW(x: Uint8Array, outLen: number): number[] {
    const out: number[] = [];
    for (let i = 0; i < x.length && out.length < outLen; i++) {
      out.push(x[i]! >> 4);
      if (out.length < outLen) out.push(x[i]! & 0x0f);
    }
    return out;
  }

  wotsDigits(digest: Uint8Array): number[] {
    if (digest.length !== N) throw new Error("digest must be 32 bytes");
    const msg = this.baseW(digest, WOTS_LEN1);
    let csum = 0;
    for (const m of msg) csum += WOTS_W - 1 - m;
    csum <<= 4; // 8 - ((len2 * lg w) mod 8) = 4
    const csumBytes = new Uint8Array([(csum >>> 8) & 0xff, csum & 0xff]);
    return msg.concat(this.baseW(csumBytes, WOTS_LEN2));
  }

  private wotsSk(seeds: Seeds, adrs: Adrs, i: number): Uint8Array {
    const a = adrs.clone();
    a.setChain(i);
    a.setHash(0);
    a.setKeyAndMask(0);
    return this.PRFkg(seeds.skSeed, a);
  }

  /** adrs must have layer/tree set; type and ots address are set here. */
  wotsPk(seeds: Seeds, adrsIn: Adrs): Uint8Array {
    const adrs = adrsIn.clone();
    const otsAddr = adrs.getU32(16);
    adrs.setType(0);
    adrs.setOts(otsAddr); // setType clears the type-specific words; keep the OTS address
    const tips: Uint8Array[] = [];
    for (let i = 0; i < WOTS_LEN; i++) {
      adrs.setChain(i);
      tips.push(this.chain(this.wotsSk(seeds, adrs, i), 0, WOTS_W - 1, seeds.pubSeed, adrs));
    }
    return this.ltree(tips, seeds.pubSeed, adrs);
  }

  wotsSign(digest: Uint8Array, seeds: Seeds, adrsIn: Adrs): Uint8Array {
    const adrs = adrsIn.clone();
    const otsAddr = adrs.getU32(16);
    adrs.setType(0);
    adrs.setOts(otsAddr); // setType clears the type-specific words; keep the OTS address
    const digits = this.wotsDigits(digest);
    const parts: Uint8Array[] = [];
    for (let i = 0; i < WOTS_LEN; i++) {
      adrs.setChain(i);
      parts.push(this.chain(this.wotsSk(seeds, adrs, i), 0, digits[i]!, seeds.pubSeed, adrs));
    }
    return concatBytes(...parts);
  }

  wotsPkFromSig(digest: Uint8Array, sig: Uint8Array, pubSeed: Uint8Array, adrsIn: Adrs): Uint8Array {
    if (sig.length !== WOTS_SIG_BYTES) throw new Error("bad WOTS+ signature length");
    const adrs = adrsIn.clone();
    const otsAddr = adrs.getU32(16);
    adrs.setType(0);
    adrs.setOts(otsAddr); // setType clears the type-specific words; keep the OTS address
    const digits = this.wotsDigits(digest);
    const tips: Uint8Array[] = [];
    for (let i = 0; i < WOTS_LEN; i++) {
      adrs.setChain(i);
      const part = sig.subarray(i * N, (i + 1) * N);
      tips.push(this.chain(part, digits[i]!, WOTS_W - 1 - digits[i]!, pubSeed, adrs));
    }
    return this.ltree(tips, pubSeed, adrs);
  }

  private randHash(left: Uint8Array, right: Uint8Array, seed: Uint8Array, adrs: Adrs): Uint8Array {
    adrs.setKeyAndMask(0);
    const key = this.PRF(seed, adrs);
    adrs.setKeyAndMask(1);
    const bm0 = this.PRF(seed, adrs);
    adrs.setKeyAndMask(2);
    const bm1 = this.PRF(seed, adrs);
    return this.H2(key, concatBytes(xorBytes(left, bm0), xorBytes(right, bm1)));
  }

  /** L-tree compression of the 67 WOTS+ chain tips. adrs carries layer/tree/ots address. */
  private ltree(nodesIn: Uint8Array[], seed: Uint8Array, otsAdrs: Adrs): Uint8Array {
    const adrs = otsAdrs.clone();
    const ltreeAddr = otsAdrs.getU32(16);
    adrs.setType(1);
    adrs.setLtree(ltreeAddr);
    let nodes = nodesIn.slice();
    let len = WOTS_LEN;
    let height = 0;
    while (len > 1) {
      adrs.setTreeHeight(height);
      const next: Uint8Array[] = [];
      for (let i = 0; i < Math.floor(len / 2); i++) {
        adrs.setTreeIndex(i);
        next.push(this.randHash(nodes[2 * i]!, nodes[2 * i + 1]!, seed, adrs));
      }
      if (len % 2 === 1) next.push(nodes[len - 1]!);
      nodes = next;
      len = Math.ceil(len / 2);
      height++;
    }
    return nodes[0]!;
  }

  // ---------- Merkle tree ----------
  /** Leaves of one XMSS tree: L-tree roots of the WOTS+ keys at (layer, tree, i). */
  treeLeaves(seeds: Seeds, layer: number, tree: bigint, height: number): Uint8Array[] {
    const leaves: Uint8Array[] = [];
    const adrs = new Adrs();
    adrs.setLayer(layer);
    adrs.setTree(tree);
    for (let i = 0; i < 1 << height; i++) {
      adrs.setOts(i);
      leaves.push(this.wotsPk(seeds, adrs));
    }
    return leaves;
  }

  private treeHashNode(leaves: Uint8Array[], level: number, index: number, seed: Uint8Array, layer: number, tree: bigint): Uint8Array {
    if (level === 0) return leaves[index]!;
    const l = this.treeHashNode(leaves, level - 1, 2 * index, seed, layer, tree);
    const r = this.treeHashNode(leaves, level - 1, 2 * index + 1, seed, layer, tree);
    const adrs = new Adrs();
    adrs.setLayer(layer);
    adrs.setTree(tree);
    adrs.setType(2);
    adrs.setTreeHeight(level - 1);
    adrs.setTreeIndex(index);
    return this.randHash(l, r, seed, adrs);
  }

  treeRoot(leaves: Uint8Array[], seed: Uint8Array, layer: number, tree: bigint, height: number): Uint8Array {
    return this.treeHashNode(leaves, height, 0, seed, layer, tree);
  }

  authPath(leaves: Uint8Array[], idx: number, seed: Uint8Array, layer: number, tree: bigint, height: number): Uint8Array[] {
    const path: Uint8Array[] = [];
    for (let j = 0; j < height; j++) {
      const sibling = (idx >>> j) ^ 1;
      path.push(this.treeHashNode(leaves, j, sibling, seed, layer, tree));
    }
    return path;
  }

  rootFromPath(leaf: Uint8Array, idx: number, path: Uint8Array[], seed: Uint8Array, layer: number, tree: bigint): Uint8Array {
    let node = leaf;
    const adrs = new Adrs();
    adrs.setLayer(layer);
    adrs.setTree(tree);
    adrs.setType(2);
    for (let j = 0; j < path.length; j++) {
      adrs.setTreeHeight(j);
      adrs.setTreeIndex(Math.floor(idx / 2 ** (j + 1)));
      const sib = path[j]!;
      node = ((idx >>> j) & 1) === 0 ? this.randHash(node, sib, seed, adrs) : this.randHash(sib, node, seed, adrs);
    }
    return node;
  }
}

// ---------- Stateful XMSS (single tree) ----------

export interface XmssPublicKey {
  root: Uint8Array;
  pubSeed: Uint8Array;
}

export interface XmssSignature {
  index: number;
  wots: Uint8Array; // 2144 bytes
  authPath: Uint8Array[]; // height * 32 bytes
}

export function encodeXmssSignature(sig: XmssSignature): Uint8Array {
  return concatBytes(toByte(sig.index, 4), sig.wots, ...sig.authPath);
}

export function decodeXmssSignature(b: Uint8Array, height: number): XmssSignature {
  const expected = 4 + WOTS_SIG_BYTES + height * N;
  if (b.length !== expected) throw new Error(`bad XMSS signature length ${b.length} != ${expected}`);
  const index = ((b[0]! << 24) | (b[1]! << 16) | (b[2]! << 8) | b[3]!) >>> 0;
  const wots = b.slice(4, 4 + WOTS_SIG_BYTES);
  const authPath: Uint8Array[] = [];
  for (let j = 0; j < height; j++) authPath.push(b.slice(4 + WOTS_SIG_BYTES + j * N, 4 + WOTS_SIG_BYTES + (j + 1) * N));
  return { index, wots, authPath };
}

/** Single-tree XMSS instance at (layer 0, tree 0). Caches leaves after first use. */
export class XmssTree {
  readonly suite: HashSuite;
  readonly height: number;
  readonly seeds: Seeds;
  private leaves?: Uint8Array[];
  private rootCache?: Uint8Array;

  constructor(masterSeed: Uint8Array, height: number, hash: HashName = "keccak256") {
    if (height < 1 || height > 20) throw new Error("height out of range");
    this.suite = new HashSuite(hash);
    this.height = height;
    this.seeds = this.suite.deriveSeeds(masterSeed);
  }
  get capacity(): number {
    return 2 ** this.height;
  }
  private getLeaves(): Uint8Array[] {
    if (!this.leaves) this.leaves = this.suite.treeLeaves(this.seeds, 0, 0n, this.height);
    return this.leaves;
  }
  publicKey(): XmssPublicKey {
    if (!this.rootCache) this.rootCache = this.suite.treeRoot(this.getLeaves(), this.seeds.pubSeed, 0, 0n, this.height);
    return { root: this.rootCache, pubSeed: this.seeds.pubSeed };
  }
  /** Signs with leaf `index`. The caller (leaf guard) is responsible for never passing an index twice for distinct messages. */
  sign(digest: Uint8Array, index: number): XmssSignature {
    if (index < 0 || index >= this.capacity) throw new Error("leaf index out of range");
    const adrs = new Adrs();
    adrs.setOts(index);
    const wots = this.suite.wotsSign(digest, this.seeds, adrs);
    const authPath = this.suite.authPath(this.getLeaves(), index, this.seeds.pubSeed, 0, 0n, this.height);
    return { index, wots, authPath };
  }
}

export function verifyXmss(suite: HashSuite, pk: XmssPublicKey, digest: Uint8Array, sig: XmssSignature, height: number): boolean {
  if (sig.authPath.length !== height) return false;
  if (sig.index < 0 || sig.index >= 2 ** height) return false;
  if (sig.wots.length !== WOTS_SIG_BYTES) return false;
  const adrs = new Adrs();
  adrs.setOts(sig.index);
  const leaf = suite.wotsPkFromSig(digest, sig.wots, pk.pubSeed, adrs);
  const root = suite.rootFromPath(leaf, sig.index, sig.authPath, pk.pubSeed, 0, 0n);
  return equalBytes(root, pk.root);
}

// ---------- Stateless hypertree (XMSS^MT) ----------

export interface HypertreeParams {
  /** Height of each layer tree. */
  layerHeight: number;
  /** Number of layers. Total index bits = layerHeight * layers. */
  layers: number;
}

/** 8 layers of height 6 = 48-bit index space (2^48 hypertree leaves). */
export const DEFAULT_HYPERTREE: HypertreeParams = { layerHeight: 6, layers: 8 };

export interface HypertreeSignature {
  index: bigint;
  layers: { wots: Uint8Array; authPath: Uint8Array[] }[];
}

export function hypertreeIndexBits(p: HypertreeParams): number {
  return p.layerHeight * p.layers;
}

export function encodeHypertreeSignature(sig: HypertreeSignature, p: HypertreeParams): Uint8Array {
  const idxBytes = Math.ceil(hypertreeIndexBits(p) / 8);
  const parts: Uint8Array[] = [toByte(sig.index, idxBytes)];
  for (const l of sig.layers) parts.push(l.wots, ...l.authPath);
  return concatBytes(...parts);
}

export function decodeHypertreeSignature(b: Uint8Array, p: HypertreeParams): HypertreeSignature {
  const idxBytes = Math.ceil(hypertreeIndexBits(p) / 8);
  const perLayer = WOTS_SIG_BYTES + p.layerHeight * N;
  if (b.length !== idxBytes + p.layers * perLayer) throw new Error("bad hypertree signature length");
  let index = 0n;
  for (let i = 0; i < idxBytes; i++) index = (index << 8n) | BigInt(b[i]!);
  const layers: { wots: Uint8Array; authPath: Uint8Array[] }[] = [];
  for (let l = 0; l < p.layers; l++) {
    const off = idxBytes + l * perLayer;
    const wots = b.slice(off, off + WOTS_SIG_BYTES);
    const authPath: Uint8Array[] = [];
    for (let j = 0; j < p.layerHeight; j++) {
      authPath.push(b.slice(off + WOTS_SIG_BYTES + j * N, off + WOTS_SIG_BYTES + (j + 1) * N));
    }
    layers.push({ wots, authPath });
  }
  return { index, layers };
}

export class Hypertree {
  readonly suite: HashSuite;
  readonly seeds: Seeds;
  readonly params: HypertreeParams;
  private rootCache?: Uint8Array;
  private treeCache = new Map<string, Uint8Array[]>();

  constructor(masterSeed: Uint8Array, params: HypertreeParams = DEFAULT_HYPERTREE, hash: HashName = "keccak256") {
    if (params.layerHeight < 1 || params.layerHeight > 10) throw new Error("layerHeight out of range");
    if (params.layers < 1 || params.layers > 16) throw new Error("layers out of range");
    if (hypertreeIndexBits(params) > 64) throw new Error("index space above 64 bits unsupported");
    this.suite = new HashSuite(hash);
    this.seeds = this.suite.deriveSeeds(masterSeed);
    this.params = params;
  }

  private leaves(layer: number, tree: bigint): Uint8Array[] {
    const k = `${layer}/${tree}`;
    let v = this.treeCache.get(k);
    if (!v) {
      v = this.suite.treeLeaves(this.seeds, layer, tree, this.params.layerHeight);
      // Bounded cache: keep at most 64 trees.
      if (this.treeCache.size >= 64) this.treeCache.clear();
      this.treeCache.set(k, v);
    }
    return v;
  }

  publicKey(): XmssPublicKey {
    if (!this.rootCache) {
      const top = this.params.layers - 1;
      this.rootCache = this.suite.treeRoot(this.leaves(top, 0n), this.seeds.pubSeed, top, 0n, this.params.layerHeight);
    }
    return { root: this.rootCache, pubSeed: this.seeds.pubSeed };
  }

  private split(index: bigint, layer: number): { leaf: number; tree: bigint } {
    const h = this.params.layerHeight;
    const mask = (1n << BigInt(h)) - 1n;
    const leaf = Number((index >> BigInt(layer * h)) & mask);
    const tree = index >> BigInt((layer + 1) * h);
    return { leaf, tree };
  }

  /** Stateless: the caller chooses `index` as a pseudorandom function of the message (see leafGuard). */
  sign(digest: Uint8Array, index: bigint): HypertreeSignature {
    const bits = hypertreeIndexBits(this.params);
    if (index < 0n || index >= 1n << BigInt(bits)) throw new Error("hypertree index out of range");
    const layers: { wots: Uint8Array; authPath: Uint8Array[] }[] = [];
    let msg = digest;
    for (let l = 0; l < this.params.layers; l++) {
      const { leaf, tree } = this.split(index, l);
      const adrs = new Adrs();
      adrs.setLayer(l);
      adrs.setTree(tree);
      adrs.setOts(leaf);
      const wots = this.suite.wotsSign(msg, this.seeds, adrs);
      const lv = this.leaves(l, tree);
      const authPath = this.suite.authPath(lv, leaf, this.seeds.pubSeed, l, tree, this.params.layerHeight);
      layers.push({ wots, authPath });
      if (l < this.params.layers - 1) msg = this.suite.treeRoot(lv, this.seeds.pubSeed, l, tree, this.params.layerHeight);
    }
    return { index, layers };
  }
}

export function verifyHypertree(suite: HashSuite, pk: XmssPublicKey, digest: Uint8Array, sig: HypertreeSignature, p: HypertreeParams): boolean {
  if (sig.layers.length !== p.layers) return false;
  const bits = hypertreeIndexBits(p);
  if (sig.index < 0n || sig.index >= 1n << BigInt(bits)) return false;
  const h = p.layerHeight;
  const mask = (1n << BigInt(h)) - 1n;
  let node = digest;
  for (let l = 0; l < p.layers; l++) {
    const leaf = Number((sig.index >> BigInt(l * h)) & mask);
    const tree = sig.index >> BigInt((l + 1) * h);
    const lay = sig.layers[l]!;
    if (lay.authPath.length !== h || lay.wots.length !== WOTS_SIG_BYTES) return false;
    const adrs = new Adrs();
    adrs.setLayer(l);
    adrs.setTree(tree);
    adrs.setOts(leaf);
    const wpk = suite.wotsPkFromSig(node, lay.wots, pk.pubSeed, adrs);
    node = suite.rootFromPath(wpk, leaf, lay.authPath, pk.pubSeed, l, tree);
  }
  return equalBytes(node, pk.root);
}
