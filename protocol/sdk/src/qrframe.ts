/**
 * Air-gapped QR payload framing for hardware signers.
 *
 * Each frame is self-describing and authenticated against reordering, mixing and truncation:
 *
 *   offset size field
 *   0      4    magic "PQLG"
 *   4      1    version = 1
 *   5      1    payload type (1 = unsigned request, 2 = XMSS signature, 3 = hypertree signature,
 *               4 = public keys, 5 = checkpoint)
 *   6      1    hash id (1 = keccak256, 2 = sha256)
 *   7      1    flags (reserved, 0)
 *   8      8    transfer id = first 8 bytes of Hash(domain || type || payload)
 *   16     2    chunk index (big endian)
 *   18     2    chunk count
 *   20     4    total payload length
 *   24     2    chunk length
 *   26     n    chunk bytes
 *   26+n   4    CRC-32 over all preceding bytes of the frame
 *
 * Frames are encoded as uppercase base32 (RFC 4648, no padding) so they survive QR alphanumeric mode.
 * Domain separation: the transfer id binds type and content, so frames from different payloads or
 * types cannot be reassembled together even if chunk counts match.
 */
import { concatBytes, crc32, toByte, utf8, equalBytes, readU32be } from "./bytes.ts";
import { hashFn, type HashName } from "./hashsig.ts";

export const QR_MAGIC = utf8("PQLG");
export const QR_HEADER_BYTES = 26;
export const QR_CRC_BYTES = 4;
export const DEFAULT_CHUNK_BYTES = 320;

export enum QrPayloadType {
  UnsignedRequest = 1,
  XmssSignature = 2,
  HypertreeSignature = 3,
  PublicKeys = 4,
  Checkpoint = 5,
}

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(data: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of data) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(s: string): Uint8Array {
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of s) {
    const idx = B32.indexOf(ch);
    if (idx < 0) throw new Error("bad base32 character");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export interface QrFrame {
  version: number;
  type: QrPayloadType;
  hash: HashName;
  transferId: Uint8Array;
  chunkIndex: number;
  chunkCount: number;
  totalLength: number;
  chunk: Uint8Array;
}

export function transferIdFor(type: QrPayloadType, payload: Uint8Array, hash: HashName): Uint8Array {
  return hashFn(hash)(concatBytes(utf8("pq-leafguard/qr-transfer/v1"), new Uint8Array([type]), payload)).slice(0, 8);
}

export function encodeFrame(f: QrFrame): string {
  const header = concatBytes(
    QR_MAGIC,
    new Uint8Array([f.version, f.type, f.hash === "keccak256" ? 1 : 2, 0]),
    f.transferId,
    toByte(f.chunkIndex, 2),
    toByte(f.chunkCount, 2),
    toByte(f.totalLength, 4),
    toByte(f.chunk.length, 2),
  );
  const body = concatBytes(header, f.chunk);
  return base32Encode(concatBytes(body, toByte(crc32(body), 4)));
}

export function decodeFrame(s: string): QrFrame {
  const b = base32Decode(s.trim().toUpperCase());
  if (b.length < QR_HEADER_BYTES + QR_CRC_BYTES) throw new Error("frame too short");
  if (!equalBytes(b.subarray(0, 4), QR_MAGIC)) throw new Error("bad magic");
  const body = b.subarray(0, b.length - 4);
  if (crc32(body) !== readU32be(b, b.length - 4)) throw new Error("crc mismatch");
  const version = b[4]!;
  if (version !== 1) throw new Error("unsupported version");
  const type = b[5]! as QrPayloadType;
  if (type < 1 || type > 5) throw new Error("unknown payload type");
  const hashId = b[6]!;
  if (hashId !== 1 && hashId !== 2) throw new Error("unknown hash id");
  if (b[7] !== 0) throw new Error("unsupported flags");
  const chunkLen = (b[24]! << 8) | b[25]!;
  if (b.length !== QR_HEADER_BYTES + chunkLen + QR_CRC_BYTES) throw new Error("chunk length mismatch");
  const chunkIndex = (b[16]! << 8) | b[17]!;
  const chunkCount = (b[18]! << 8) | b[19]!;
  if (chunkCount === 0 || chunkIndex >= chunkCount) throw new Error("bad chunk index");
  return {
    version,
    type,
    hash: hashId === 1 ? "keccak256" : "sha256",
    transferId: b.slice(8, 16),
    chunkIndex,
    chunkCount,
    totalLength: readU32be(b, 20),
    chunk: b.slice(26, 26 + chunkLen),
  };
}

export function encodeQrPayload(
  type: QrPayloadType,
  payload: Uint8Array,
  opts: { chunkBytes?: number; hash?: HashName } = {},
): string[] {
  const chunkBytes = opts.chunkBytes ?? DEFAULT_CHUNK_BYTES;
  const hash = opts.hash ?? "keccak256";
  if (chunkBytes < 1 || chunkBytes > 0xffff) throw new Error("bad chunk size");
  const chunkCount = Math.max(1, Math.ceil(payload.length / chunkBytes));
  if (chunkCount > 0xffff) throw new Error("too many chunks");
  const transferId = transferIdFor(type, payload, hash);
  const frames: string[] = [];
  for (let i = 0; i < chunkCount; i++) {
    frames.push(
      encodeFrame({
        version: 1,
        type,
        hash,
        transferId,
        chunkIndex: i,
        chunkCount,
        totalLength: payload.length,
        chunk: payload.slice(i * chunkBytes, Math.min(payload.length, (i + 1) * chunkBytes)),
      }),
    );
  }
  return frames;
}

/** Reassembles frames (any order, duplicates allowed). Throws on mixed transfers, corruption or gaps. */
export function decodeQrPayload(frames: string[]): { type: QrPayloadType; hash: HashName; payload: Uint8Array } {
  if (frames.length === 0) throw new Error("no frames");
  const decoded = frames.map(decodeFrame);
  const first = decoded[0]!;
  const chunks = new Map<number, Uint8Array>();
  for (const f of decoded) {
    if (f.type !== first.type || f.hash !== first.hash || !equalBytes(f.transferId, first.transferId)) {
      throw new Error("mixed transfers");
    }
    if (f.chunkCount !== first.chunkCount || f.totalLength !== first.totalLength) throw new Error("inconsistent header");
    const prev = chunks.get(f.chunkIndex);
    if (prev && !equalBytes(prev, f.chunk)) throw new Error("conflicting duplicate chunk");
    chunks.set(f.chunkIndex, f.chunk);
  }
  if (chunks.size !== first.chunkCount) throw new Error("missing chunks");
  const parts: Uint8Array[] = [];
  for (let i = 0; i < first.chunkCount; i++) parts.push(chunks.get(i)!);
  const payload = concatBytes(...parts);
  if (payload.length !== first.totalLength) throw new Error("total length mismatch");
  if (!equalBytes(transferIdFor(first.type, payload, first.hash), first.transferId)) throw new Error("transfer id mismatch");
  return { type: first.type, hash: first.hash, payload };
}
