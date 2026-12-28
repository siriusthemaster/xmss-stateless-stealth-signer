/**
 * Pure hash-based post-quantum stealth derivation. No I/O, no storage, no network.
 *
 * A recipient publishes a stealth meta-record: (hypertree/XMSS public roots, view commitment).
 * The sender derives a one-time stealth identifier from a fresh one-time sender seed:
 *   shared      = Hash("pq-leafguard/stealth/shared/v1" || viewCommit || senderSeed)
 *   stealthId   = Hash("pq-leafguard/stealth/id/v1" || keyId || shared)
 * The spending authorization for that stealth identifier is a hash-based signature by the
 * recipient's leaf guard over (stealthId, transaction digest). Nothing here touches keys at rest.
 */
import { concatBytes, toByte, utf8 } from "./bytes.ts";
import { hashFn, type HashName } from "./hashsig.ts";

export interface StealthMetaRecord {
  keyId: Uint8Array;
  viewCommit: Uint8Array;
}

export function viewCommitment(viewSeed: Uint8Array, hash: HashName = "keccak256"): Uint8Array {
  return hashFn(hash)(concatBytes(utf8("pq-leafguard/stealth/view-commit/v1"), viewSeed));
}

export function deriveStealthId(
  meta: StealthMetaRecord,
  senderSeed: Uint8Array,
  hash: HashName = "keccak256",
): { stealthId: Uint8Array; shared: Uint8Array } {
  if (meta.keyId.length !== 32 || meta.viewCommit.length !== 32 || senderSeed.length !== 32) {
    throw new Error("inputs must be 32 bytes");
  }
  const H = hashFn(hash);
  const shared = H(concatBytes(utf8("pq-leafguard/stealth/shared/v1"), meta.viewCommit, senderSeed));
  const stealthId = H(concatBytes(utf8("pq-leafguard/stealth/id/v1"), meta.keyId, shared));
  return { stealthId, shared };
}

/** Recipient-side check that a published (senderSeed, stealthId) pair belongs to this meta-record. */
export function checkStealthId(
  meta: StealthMetaRecord,
  senderSeed: Uint8Array,
  stealthId: Uint8Array,
  hash: HashName = "keccak256",
): boolean {
  const d = deriveStealthId(meta, senderSeed, hash);
  if (d.stealthId.length !== stealthId.length) return false;
  let diff = 0;
  for (let i = 0; i < stealthId.length; i++) diff |= d.stealthId[i]! ^ stealthId[i]!;
  return diff === 0;
}

/** Message a stealth spend signs: binds stealth id, chain id and the transaction digest. */
export function stealthSpendMessage(stealthId: Uint8Array, chainId: bigint, txDigest: Uint8Array): Uint8Array {
  return concatBytes(utf8("pq-leafguard/stealth/spend/v1"), stealthId, toByte(chainId, 8), txDigest);
}
