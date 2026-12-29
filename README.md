# xmss-stateless-stealth-signer

Crash-safe leaf guard for hash-based post-quantum stealth spending keys, with a stateless hypertree fallback and an on-chain leaf guard verifier.

A stateful XMSS key must never sign two different digests with the same one-time leaf. Crashes, disk snapshot rollbacks and restores of one backup onto several devices can all rewind a leaf counter. This repository makes leaf reuse detectable and, where possible, impossible:

1. **Write-ahead reservation.** Leaf `i` is durably reserved (fsync + atomic rename) before any signature byte for leaf `i` is computed.
2. **Freshness proof before stateful signing.** A stateful leaf is released only when the guard can prove its state is fresh: an external monotonic counter (secure element, TPM NV counter or witness checkpoint) is present and not ahead of the persisted generation, or, within the process that created the key and only if the caller opts in, a boot ticket matches the live process.
3. **Stateless fallback.** Otherwise the guard signs with an XMSS^MT hypertree whose index is a keyed PRF (`Keccak-256(tag || sk_prf || keyId || digest)`, where `sk_prf` is derived from `masterSeed`). It keeps no state, so it cannot be rolled back into reuse, and the same message always maps to the same index.
4. **On-chain defence in depth.** `PqStealthLeafGuardVerifier` records the first digest per `(keyId, leaf)` and rejects any later distinct digest for that leaf. Identical resubmission is idempotent.

Author: Sirius (@siriusthemaster)

## Components

| Path | Content |
| --- | --- |
| `protocol/sdk` | TypeScript WOTS+, XMSS, XMSS^MT, leaf guard, durable stores, air-gapped QR framing, stealth identifier derivation, crash chaos fuzzer |
| `protocol/contracts` | `PqStealthLeafGuardVerifier.sol` (Solidity 0.8.28), unit, fuzz and invariant tests, SDK-generated fixtures |
| `protocol/scripts/forge-seeded.sh` | Runs `forge test` with the fuzz seed set to the current commit SHA |

## Parameters

| Parameter | Value |
| --- | --- |
| Hash | Keccak-256 (SDK also supports SHA-256) |
| WOTS+ | `n = 32`, `w = 16`, `len = 67`, signature 2144 bytes |
| XMSS fixture height | 6 (64 leaves) |
| Hypertree fixture | 4 layers x height 3 (12-bit index space) |
| Structure | RFC 8391 sections 3 and 4 (ADRS layout, L-tree, randomized hashing) |

## Measured gas

| Call | Gas |
| --- | --- |
| `verifyAndConsumeXmss` (height 6, first consume) | 428,925 |
| `verifyAndConsumeXmss` (idempotent resubmit) | 349,706 |
| `verifyXmssView` (height 6, no state change) | 286,165 |
| `verifyAndRecordHypertree` (4 layers x height 3) | 1,231,726 |

Measured inside `PqStealthLeafGuardVerifierTest.test_gas_report` (excluding transaction intrinsic gas and calldata cost) using packed 32-byte RFC 8391 ADRS and zero-allocation scratch-buffer hashing. At 1,231,726 gas, the 4x3 hypertree fixture fits well under the EIP-7825 16,777,216 (2^24) transaction gas cap.

## Domain separation

The signed digest is `Hash(scheme || keyId || uint32(len(context)) || context || message)`, identical in the SDK and the verifier. The verifier does not read `chainid` or `address(this)` itself. Callers MUST encode the chain id and the verifier address into `context`; otherwise a signature can be replayed on another chain or deployment that registered the same key.

The fixtures follow this rule: their context is `"erc8441-stealth-spend" || uint64(chainId) || verifier`, with chain id 31337 and the verifier deployed at the address recorded in `leafguard.json` (`chainId` and `verifier` fields).

## What proofs and tests do not cover

- **Rollback across a restart without an external counter.** The boot ticket is stored on the same disk as the state, so a snapshot rollback followed by a process restart re-synchronises it. The guard therefore refuses stateful XMSS after any restart (`boot()`) unless an external monotonic counter exists, and falls back to the hypertree. Deployments that want stateful signing across restarts need a real monotonic counter.
- **Counter trust.** Rollback detection with a counter assumes the counter is outside the snapshot domain and cannot be reset by the same fault that rolls back the disk. A counter restored together with the disk gives no protection.
- **Device identity.** Multi-device restore detection assumes `deviceId` is derived from hardware and is not part of a backup. If a backup carries the device id, a restored copy looks like the original device.
- **Hypertree index collisions.** The stateless index is derived from a secret keyed PRF truncated to the hypertree index space (12 bits in the fixtures). Keying blocks offline chosen-message grinding by an adversary who knows only public keys, but birthday collisions still scale with the index bit-width. Two different messages can map to the same index, and signing two distinct digests at one index weakens the underlying WOTS+ keys. Production parameters need a much larger index space (for example 64 bits or more).
- **Not constant time.** The TypeScript implementation is not hardened against timing or cache side channels.
- **Not SPHINCS+ / SLH-DSA.** The construction follows RFC 8391 structure with Keccak-256 and is not interoperable with FIPS 205 encodings.
- **Fixture sizes are small.** Tests use XMSS height 6 and a 12-bit hypertree for speed. Larger trees change performance, not the logic.
- The chaos fuzzer runs randomized crash, rollback, reboot, multi-device restore and corruption schedules and checks an oracle of released signatures. It is not a formal proof.
- No external review.

## #build quickstart

```bash
# 1. protocol contracts (unit, fuzz, invariants)
cd protocol/contracts && forge test

# 2. commit-SHA-seeded fuzz
cd protocol && ./scripts/forge-seeded.sh

# 3. TypeScript SDK tests, including crash chaos and privacy checks
cd protocol/sdk && npm test && npm run typecheck

# 4. static analysis
cd protocol/contracts && slither . --fail-high
```

## License

MIT
