// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {PqStealthLeafGuardVerifier as V} from "../src/PqStealthLeafGuardVerifier.sol";

contract LeafGuardHandler is Test {
    V public v;
    bytes32 public keyId;
    bytes public context;
    bytes[] public messages;
    V.XmssSig[] internal sigs;
    bytes[] public htMessages;
    V.HypertreeSig[] internal htSigs;

    /// leaf => first digest recorded (ghost)
    mapping(uint32 => bytes32) public ghostLeafDigest;
    mapping(uint32 => bool) public ghostLeafSeen;
    uint256 public ghostConsumed;
    uint256 public conflictsRejected;
    uint256 public conflictsAccepted;
    uint256 public invalidAccepted;
    uint256 public calls;

    constructor(V v_, bytes32 keyId_, bytes memory context_) {
        v = v_;
        keyId = keyId_;
        context = context_;
        string memory j = vm.readFile("./test/fixtures/leafguard.json");
        for (uint256 i = 0; i < 4; i++) {
            string memory p = string.concat(".xmss[", vm.toString(i), "]");
            messages.push(vm.parseJsonBytes(j, string.concat(p, ".message")));
            V.XmssSig memory s;
            s.leaf = uint32(vm.parseJsonUint(j, string.concat(p, ".leaf")));
            s.wots = vm.parseJsonBytes(j, string.concat(p, ".wots"));
            s.authPath = vm.parseJsonBytes32Array(j, string.concat(p, ".authPath"));
            sigs.push(s);
        }
        for (uint256 i = 0; i < 3; i++) {
            string memory p = string.concat(".hypertree[", vm.toString(i), "]");
            htMessages.push(vm.parseJsonBytes(j, string.concat(p, ".message")));
            V.HypertreeSig memory h;
            h.index = uint64(vm.parseJsonUint(j, string.concat(p, ".index")));
            h.wots = vm.parseJsonBytes(j, string.concat(p, ".wots"));
            h.authPaths = vm.parseJsonBytes32Array(j, string.concat(p, ".authPaths"));
            htSigs.push(h);
        }
    }

    function consume(uint256 sigIdx, uint256 msgIdx) external {
        calls++;
        sigIdx %= 4;
        msgIdx %= 4;
        V.XmssSig memory s = sigs[sigIdx];
        bytes memory m = messages[msgIdx];
        bytes32 d = v.xmssDigest(keyId, context, m);
        try v.verifyAndConsumeXmss(keyId, context, m, s) {
            if (sigIdx != msgIdx) invalidAccepted++;
            if (!ghostLeafSeen[s.leaf]) {
                ghostLeafSeen[s.leaf] = true;
                ghostLeafDigest[s.leaf] = d;
                ghostConsumed++;
            } else if (ghostLeafDigest[s.leaf] != d) {
                conflictsAccepted++;
            }
        } catch {
            if (sigIdx == msgIdx && ghostLeafSeen[s.leaf] && ghostLeafDigest[s.leaf] != d) conflictsRejected++;
        }
    }

    /// @dev Simulates a signer fault that produced a second valid signature on an already consumed leaf
    ///      for a different digest, by pre-recording a foreign digest for that leaf via storage writes.
    function consumeAfterForeignLeafRecord(uint256 sigIdx, bytes32 foreign) external {
        calls++;
        sigIdx %= 4;
        V.XmssSig memory s = sigs[sigIdx];
        bytes memory m = messages[sigIdx];
        bytes32 d = v.xmssDigest(keyId, context, m);
        if (foreign == bytes32(0) || foreign == d) return;
        if (v.leafDigest(keyId, s.leaf) != bytes32(0)) return;
        // leafDigest mapping slot: keccak256(leaf . keccak256(keyId . slot))
        bytes32 base = keccak256(abi.encode(keyId, uint256(2)));
        bytes32 slot = keccak256(abi.encode(uint256(s.leaf), base));
        vm.store(address(v), slot, foreign);
        try v.verifyAndConsumeXmss(keyId, context, m, s) {
            conflictsAccepted++;
        } catch {
            conflictsRejected++;
        }
        // restore the foreign record so later calls stay consistent with the ghost model
        vm.store(address(v), slot, bytes32(0));
    }

    function recordHypertree(uint256 sigIdx, uint256 msgIdx) external {
        calls++;
        sigIdx %= 3;
        msgIdx %= 3;
        try v.verifyAndRecordHypertree(keyId, context, htMessages[msgIdx], htSigs[sigIdx]) {
            if (sigIdx != msgIdx) invalidAccepted++;
        } catch {}
    }

    function leafSig(uint256 i) external view returns (V.XmssSig memory) {
        return sigs[i % 4];
    }
}

contract PqStealthLeafGuardInvariantTest is StdInvariant, Test {
    V v;
    LeafGuardHandler handler;
    bytes32 keyId;

    /// The fixture context binds the verifier address, so the verifier must live at the address
    /// recorded in the fixture. The verifier has no constructor or immutables, so etching the
    /// runtime code of a fresh deployment there yields an identical, empty-storage instance.
    function _deployAtFixtureAddress(string memory j) internal returns (V deployed) {
        address at = vm.parseJsonAddress(j, ".verifier");
        vm.etch(at, address(new V()).code);
        deployed = V(at);
    }

    function setUp() public {
        string memory j = vm.readFile("./test/fixtures/leafguard.json");
        v = _deployAtFixtureAddress(j);
        bytes memory context = vm.parseJsonBytes(j, ".context");
        keyId = v.registerKey(
            vm.parseJsonBytes32(j, ".xmssRoot"),
            vm.parseJsonBytes32(j, ".xmssPubSeed"),
            uint8(vm.parseJsonUint(j, ".xmssHeight")),
            vm.parseJsonBytes32(j, ".htRoot"),
            vm.parseJsonBytes32(j, ".htPubSeed"),
            uint8(vm.parseJsonUint(j, ".htLayerHeight")),
            uint8(vm.parseJsonUint(j, ".htLayers"))
        );
        handler = new LeafGuardHandler(v, keyId, context);
        targetContract(address(handler));
    }

    /// Bitmap bit set iff a digest is recorded for that leaf.
    function invariant_bitmapMatchesDigestMap() public view {
        for (uint32 l = 0; l < 8; l++) {
            assertEq(v.isLeafConsumed(keyId, l), v.leafDigest(keyId, l) != bytes32(0));
        }
    }

    /// Consumed counter equals number of distinct recorded leaves.
    function invariant_consumedCountMatches() public view {
        uint256 n = 0;
        for (uint32 l = 0; l < 8; l++) {
            if (v.leafDigest(keyId, l) != bytes32(0)) n++;
        }
        assertEq(v.consumedLeaves(keyId), n);
        assertEq(handler.ghostConsumed(), n);
    }

    /// A recorded leaf digest never changes.
    function invariant_leafDigestImmutableOnceSet() public view {
        for (uint32 l = 0; l < 4; l++) {
            if (handler.ghostLeafSeen(l)) assertEq(v.leafDigest(keyId, l), handler.ghostLeafDigest(l));
        }
    }

    /// No distinct-digest reuse of a leaf or invalid signature is ever accepted.
    function invariant_noConflictOrInvalidAccepted() public view {
        assertEq(handler.conflictsAccepted(), 0);
        assertEq(handler.invalidAccepted(), 0);
    }

    function invariant_callSummary() public view {
        assertGe(handler.calls() + 1, 1);
    }
}
