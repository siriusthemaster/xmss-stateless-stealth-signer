// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdStorage, StdStorage} from "forge-std/StdStorage.sol";
import {PqStealthLeafGuardVerifier as V} from "../src/PqStealthLeafGuardVerifier.sol";

/// @notice Regression suite: leaf-index overflow, hypertree index boundary, foreign-key rejection and
///         repeated (3x) leaf reuse. Local deterministic only: fixture signatures plus disposable dummy keys.
contract PqStealthLeafGuardVerifierRegressionTest is Test {
    using stdStorage for StdStorage;

    string constant FX = "./test/fixtures/leafguard.json";

    V v;
    bytes32 keyId;
    bytes context;
    uint8 xmssHeight;
    uint8 htLayerHeight;
    uint8 htLayers;

    /// The fixture context binds the verifier address, so the verifier must live at the address
    /// recorded in the fixture. The verifier has no constructor or immutables, so etching the
    /// runtime code of a fresh deployment there yields an identical, empty-storage instance.
    function _deployAtFixtureAddress(string memory j) internal returns (V deployed) {
        address at = vm.parseJsonAddress(j, ".verifier");
        vm.etch(at, address(new V()).code);
        deployed = V(at);
    }

    function setUp() public {
        string memory j = vm.readFile(FX);
        v = _deployAtFixtureAddress(j);
        context = vm.parseJsonBytes(j, ".context");
        xmssHeight = uint8(vm.parseJsonUint(j, ".xmssHeight"));
        htLayerHeight = uint8(vm.parseJsonUint(j, ".htLayerHeight"));
        htLayers = uint8(vm.parseJsonUint(j, ".htLayers"));
        keyId = v.registerKey(
            vm.parseJsonBytes32(j, ".xmssRoot"),
            vm.parseJsonBytes32(j, ".xmssPubSeed"),
            xmssHeight,
            vm.parseJsonBytes32(j, ".htRoot"),
            vm.parseJsonBytes32(j, ".htPubSeed"),
            htLayerHeight,
            htLayers
        );
    }

    // ---------------- helpers ----------------

    function _xmss(uint256 i) internal view returns (bytes memory message, V.XmssSig memory sig) {
        string memory j = vm.readFile(FX);
        string memory p = string.concat(".xmss[", vm.toString(i), "]");
        message = vm.parseJsonBytes(j, string.concat(p, ".message"));
        sig.leaf = uint32(vm.parseJsonUint(j, string.concat(p, ".leaf")));
        sig.wots = vm.parseJsonBytes(j, string.concat(p, ".wots"));
        sig.authPath = vm.parseJsonBytes32Array(j, string.concat(p, ".authPath"));
    }

    function _ht(uint256 i) internal view returns (bytes memory message, V.HypertreeSig memory sig) {
        string memory j = vm.readFile(FX);
        string memory p = string.concat(".hypertree[", vm.toString(i), "]");
        message = vm.parseJsonBytes(j, string.concat(p, ".message"));
        sig.index = uint64(vm.parseJsonUint(j, string.concat(p, ".index")));
        sig.wots = vm.parseJsonBytes(j, string.concat(p, ".wots"));
        sig.authPaths = vm.parseJsonBytes32Array(j, string.concat(p, ".authPaths"));
    }

    /// Disposable key with arbitrary roots: nothing can ever sign for it, which is what the
    /// overflow and foreign-key tests need.
    function _dummyKey(bytes32 salt, uint8 xh, uint8 lh, uint8 layers) internal returns (bytes32) {
        return v.registerKey(keccak256(abi.encode("xr", salt)), keccak256(abi.encode("xs", salt)), xh,
            keccak256(abi.encode("hr", salt)), keccak256(abi.encode("hs", salt)), lh, layers);
    }

    function _zeroXmss(uint256 h, uint32 leaf) internal pure returns (V.XmssSig memory s) {
        s.leaf = leaf;
        s.wots = new bytes(2144);
        s.authPath = new bytes32[](h);
    }

    function _zeroHt(uint256 layers, uint256 lh, uint64 index) internal pure returns (V.HypertreeSig memory s) {
        s.index = index;
        s.wots = new bytes(layers * 2144);
        s.authPaths = new bytes32[](layers * lh);
    }

    // ---------------- leaf index overflow (fixture key, h = 6) ----------------

    function testFuzz_leafAtOrAboveRange_reverts(uint32 leaf) public {
        leaf = uint32(bound(uint256(leaf), uint256(1) << xmssHeight, type(uint32).max));
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        s.leaf = leaf;
        vm.expectRevert(V.LeafOutOfRange.selector);
        v.verifyAndConsumeXmss(keyId, context, m, s);
        vm.expectRevert(V.LeafOutOfRange.selector);
        v.verifyXmssView(keyId, context, m, s);
        assertEq(v.consumedLeaves(keyId), 0);
        assertEq(v.leafBitmapWord(keyId, leaf >> 8), 0);
    }

    function test_leafBoundaryValues() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        uint32 cap = uint32(1) << xmssHeight;
        // last in-range leaf: passes range check, fails signature (fixture sig is for leaf 0)
        s.leaf = cap - 1;
        assertFalse(v.verifyXmssView(keyId, context, m, s));
        // first out-of-range, uint32 max, and a value whose low bits alias an in-range leaf
        uint32[3] memory bad = [cap, type(uint32).max, uint32(0x1_0000_0000 - 1) & ~uint32(cap - 1)];
        for (uint256 i = 0; i < bad.length; i++) {
            s.leaf = bad[i];
            vm.expectRevert(V.LeafOutOfRange.selector);
            v.verifyXmssView(keyId, context, m, s);
        }
        // leaf 2^h + 0 aliases leaf 0 modulo 2^h; it must not be accepted as leaf 0
        (, s) = _xmss(0);
        s.leaf = cap;
        vm.expectRevert(V.LeafOutOfRange.selector);
        v.verifyAndConsumeXmss(keyId, context, m, s);
        assertFalse(v.isLeafConsumed(keyId, 0));
    }

    function testFuzz_inRangeWrongLeaf_rejectedNoState(uint8 other) public {
        (bytes memory m, V.XmssSig memory s) = _xmss(1);
        uint32 l = uint32(bound(other, 0, (uint256(1) << xmssHeight) - 1));
        vm.assume(l != s.leaf);
        s.leaf = l;
        assertFalse(v.verifyXmssView(keyId, context, m, s));
        vm.expectRevert(V.InvalidSignature.selector);
        v.verifyAndConsumeXmss(keyId, context, m, s);
        assertEq(v.consumedLeaves(keyId), 0);
        assertFalse(v.isLeafConsumed(keyId, l));
        assertEq(v.leafDigest(keyId, l), bytes32(0));
    }

    /// Maximum supported height (20): 2^20 reverts, 2^20 - 1 is only a signature failure.
    function testFuzz_maxHeightLeafBoundary(uint32 leaf) public {
        bytes32 k = _dummyKey("h20", 20, 4, 3);
        bytes memory m = hex"1234";
        V.XmssSig memory s = _zeroXmss(20, 0);
        s.leaf = uint32(1) << 20;
        vm.expectRevert(V.LeafOutOfRange.selector);
        v.verifyXmssView(k, context, m, s);
        s.leaf = (uint32(1) << 20) - 1;
        assertFalse(v.verifyXmssView(k, context, m, s));
        s.leaf = uint32(bound(uint256(leaf), uint256(1) << 20, type(uint32).max));
        vm.expectRevert(V.LeafOutOfRange.selector);
        v.verifyAndConsumeXmss(k, context, m, s);
    }

    // ---------------- hypertree boundary ----------------

    function testFuzz_hypertreeIndexAtOrAboveRange_reverts(uint64 index) public {
        uint256 bits = uint256(htLayerHeight) * htLayers;
        index = uint64(bound(uint256(index), uint256(1) << bits, type(uint64).max));
        (bytes memory m, V.HypertreeSig memory s) = _ht(0);
        s.index = index;
        vm.expectRevert(V.IndexOutOfRange.selector);
        v.verifyAndRecordHypertree(keyId, context, m, s);
        vm.expectRevert(V.IndexOutOfRange.selector);
        v.verifyHypertreeView(keyId, context, m, s);
        assertEq(v.hypertreeDigest(keyId, index), bytes32(0));
    }

    function test_hypertreeIndexBoundary() public {
        uint256 bits = uint256(htLayerHeight) * htLayers;
        (bytes memory m, V.HypertreeSig memory s) = _ht(0);
        s.index = uint64((uint256(1) << bits) - 1);
        assertFalse(v.verifyHypertreeView(keyId, context, m, s));
        s.index = uint64(uint256(1) << bits);
        vm.expectRevert(V.IndexOutOfRange.selector);
        v.verifyHypertreeView(keyId, context, m, s);
    }

    function testFuzz_hypertreeInRangeWrongIndex_rejectedNoState(uint16 idx) public {
        (bytes memory m, V.HypertreeSig memory s) = _ht(1);
        uint64 n = uint64(bound(idx, 0, (uint256(1) << (uint256(htLayerHeight) * htLayers)) - 1));
        vm.assume(n != s.index);
        s.index = n;
        assertFalse(v.verifyHypertreeView(keyId, context, m, s));
        vm.expectRevert(V.InvalidSignature.selector);
        v.verifyAndRecordHypertree(keyId, context, m, s);
        assertEq(v.hypertreeDigest(keyId, n), bytes32(0));
    }

    /// Full 64-bit index space (8 layers x 8 bits): no range check applies and no overflow occurs.
    function testFuzz_hypertree64BitIndex_noOverflow(uint64 index) public {
        bytes32 k = _dummyKey("ht64", 4, 8, 8);
        V.HypertreeSig memory s = _zeroHt(8, 8, index);
        assertFalse(v.verifyHypertreeView(k, context, hex"01", s));
        vm.expectRevert(V.InvalidSignature.selector);
        v.verifyAndRecordHypertree(k, context, hex"01", s);
        assertEq(v.hypertreeDigest(k, index), bytes32(0));
    }

    function test_registerKey_hypertreeBitBudget() public {
        // 7 layers x 10 bits = 70 > 64 is rejected; 6 x 10 = 60 and 8 x 8 = 64 are accepted
        vm.expectRevert(V.BadHeight.selector);
        v.registerKey(bytes32(uint256(1)), bytes32(0), 6, bytes32(0), bytes32(0), 10, 7);
        _dummyKey("a", 6, 10, 6);
        _dummyKey("b", 6, 8, 8);
        vm.expectRevert(V.BadHeight.selector);
        v.registerKey(bytes32(uint256(2)), bytes32(0), 21, bytes32(0), bytes32(0), 4, 3);
        vm.expectRevert(V.BadHeight.selector);
        v.registerKey(bytes32(uint256(3)), bytes32(0), 6, bytes32(0), bytes32(0), 11, 3);
        vm.expectRevert(V.BadHeight.selector);
        v.registerKey(bytes32(uint256(4)), bytes32(0), 6, bytes32(0), bytes32(0), 4, 17);
    }

    // ---------------- foreign key rejection ----------------

    /// A valid fixture signature must not verify under any other registered key of the same height.
    function testFuzz_foreignKeySameShape_rejected(bytes32 salt) public {
        bytes32 other = _dummyKey(salt, xmssHeight, htLayerHeight, htLayers);
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        assertFalse(v.verifyXmssView(other, context, m, s));
        vm.expectRevert(V.InvalidSignature.selector);
        v.verifyAndConsumeXmss(other, context, m, s);
        assertEq(v.consumedLeaves(other), 0);
        assertEq(v.consumedLeaves(keyId), 0);

        (bytes memory hm, V.HypertreeSig memory hs) = _ht(0);
        assertFalse(v.verifyHypertreeView(other, context, hm, hs));
        vm.expectRevert(V.InvalidSignature.selector);
        v.verifyAndRecordHypertree(other, context, hm, hs);
        assertEq(v.hypertreeDigest(other, hs.index), bytes32(0));
    }

    /// Foreign key with a different shape: length checks reject before any hashing.
    function test_foreignKeyDifferentShape_rejected() public {
        bytes32 tall = _dummyKey("tall", 10, 5, 4);
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        vm.expectRevert(V.BadSignatureLength.selector);
        v.verifyXmssView(tall, context, m, s);
        (bytes memory hm, V.HypertreeSig memory hs) = _ht(0);
        vm.expectRevert(V.BadSignatureLength.selector);
        v.verifyHypertreeView(tall, context, hm, hs);
    }

    /// A key that is not registered never verifies, for any id, and mutates nothing.
    function testFuzz_unregisteredKey_rejected(bytes32 unknown) public {
        vm.assume(unknown != keyId);
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        assertFalse(v.verifyXmssView(unknown, context, m, s));
        vm.expectRevert(V.UnknownKey.selector);
        v.verifyAndConsumeXmss(unknown, context, m, s);
        (bytes memory hm, V.HypertreeSig memory hs) = _ht(0);
        assertFalse(v.verifyHypertreeView(unknown, context, hm, hs));
        vm.expectRevert(V.UnknownKey.selector);
        v.verifyAndRecordHypertree(unknown, context, hm, hs);
    }

    /// A key id whose registered components differ in any one field is a different key.
    function testFuzz_keyIdBindsAllComponents(bytes32 a, bytes32 b, bytes32 c, bytes32 d, uint8 which) public view {
        bytes32 base = v.computeKeyId(a, b, 10, c, d, 4, 2);
        bytes32 flip = bytes32(uint256(1));
        bytes32 changed = which % 4 == 0
            ? v.computeKeyId(a ^ flip, b, 10, c, d, 4, 2)
            : which % 4 == 1 ? v.computeKeyId(a, b ^ flip, 10, c, d, 4, 2)
            : which % 4 == 2 ? v.computeKeyId(a, b, 10, c ^ flip, d, 4, 2) : v.computeKeyId(a, b, 10, c, d ^ flip, 4, 2);
        assertTrue(base != changed);
    }

    // ---------------- repeated leaf reuse (3x) ----------------

    /// Simulate a prior consumption of leaf L by a different digest (as a buggy signer would leave behind),
    /// then submit the valid signature three times: every attempt is rejected and state never moves.
    function test_threeTimesLeafReuse_distinctDigest_rejected() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(2);
        bytes32 prior = keccak256("prior-digest");
        stdstore.target(address(v)).sig("leafDigest(bytes32,uint32)").with_key(keyId).with_key(uint256(s.leaf))
            .checked_write(prior);
        for (uint256 i = 0; i < 3; i++) {
            vm.expectRevert(
                abi.encodeWithSelector(
                    V.LeafReusedForDistinctDigest.selector, keyId, s.leaf, prior, v.xmssDigest(keyId, context, m)
                )
            );
            v.verifyAndConsumeXmss(keyId, context, m, s);
            assertEq(v.leafDigest(keyId, s.leaf), prior);
            assertEq(v.consumedLeaves(keyId), 0);
            assertEq(v.rejectedLeafConflicts(keyId), 0); // revert rolls the counter back
        }
    }

    function test_threeTimesHypertreeReuse_distinctDigest_rejected() public {
        (bytes memory m, V.HypertreeSig memory s) = _ht(1);
        bytes32 prior = keccak256("prior-ht-digest");
        stdstore.target(address(v)).sig("hypertreeDigest(bytes32,uint64)").with_key(keyId).with_key(uint256(s.index))
            .checked_write(prior);
        for (uint256 i = 0; i < 3; i++) {
            vm.expectRevert(
                abi.encodeWithSelector(
                    V.HypertreeIndexReusedForDistinctDigest.selector,
                    keyId,
                    s.index,
                    prior,
                    v.hypertreeDigestOf(keyId, context, m)
                )
            );
            v.verifyAndRecordHypertree(keyId, context, m, s);
            assertEq(v.hypertreeDigest(keyId, s.index), prior);
        }
    }

    /// Same digest 3x on the same leaf: first records, the next two are idempotent, counters stay at 1.
    function testFuzz_threeTimesSameDigest_idempotent(uint8 which) public {
        uint256 i = which % 4;
        (bytes memory m, V.XmssSig memory s) = _xmss(i);
        assertEq(uint256(v.verifyAndConsumeXmss(keyId, context, m, s)), uint256(V.RecordResult.Recorded));
        for (uint256 r = 0; r < 2; r++) {
            assertEq(uint256(v.verifyAndConsumeXmss(keyId, context, m, s)), uint256(V.RecordResult.AlreadyRecorded));
        }
        assertEq(v.consumedLeaves(keyId), 1);
        assertEq(v.leafBitmapWord(keyId, 0), uint256(1) << i);
        assertEq(v.leafDigest(keyId, uint32(i)), v.xmssDigest(keyId, context, m));
    }

    /// A different valid leaf signature cannot be passed off under another leaf's slot (3 attempts).
    function test_threeTimesLeafRelabel_rejected() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(1);
        for (uint32 l = 2; l < 5; l++) {
            s.leaf = l;
            vm.expectRevert(V.InvalidSignature.selector);
            v.verifyAndConsumeXmss(keyId, context, m, s);
            assertFalse(v.isLeafConsumed(keyId, l));
        }
        assertEq(v.consumedLeaves(keyId), 0);
    }

    function testFuzz_bitmapWordIsolation(uint32 leaf) public view {
        // Out-of-range leaves never touch the bitmap of an in-range word.
        assertEq(v.leafBitmapWord(keyId, leaf >> 8), 0);
        assertFalse(v.isLeafConsumed(keyId, leaf));
    }

    // ---------------- deployment binding of the fixture context ----------------

    function _contextFor(uint64 chainId, address verifier) internal pure returns (bytes memory) {
        return abi.encodePacked("erc8441-stealth-spend", chainId, verifier);
    }

    function _registerFixtureKey(V target) internal returns (bytes32) {
        string memory j = vm.readFile(FX);
        return target.registerKey(
            vm.parseJsonBytes32(j, ".xmssRoot"),
            vm.parseJsonBytes32(j, ".xmssPubSeed"),
            xmssHeight,
            vm.parseJsonBytes32(j, ".htRoot"),
            vm.parseJsonBytes32(j, ".htPubSeed"),
            htLayerHeight,
            htLayers
        );
    }

    /// The fixture context is tag || uint64(chainId) || verifier address, as the README requires.
    function test_fixtureContextBindsChainIdAndVerifierAddress() public view {
        string memory j = vm.readFile(FX);
        assertEq(vm.parseJsonUint(j, ".chainId"), block.chainid);
        assertEq(vm.parseJsonAddress(j, ".verifier"), address(v));
        assertEq(context, _contextFor(uint64(block.chainid), address(v)));
        assertEq(context.length, 21 + 8 + 20);
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        assertTrue(v.verifyXmssView(keyId, context, m, s));
        (bytes memory hm, V.HypertreeSig memory hs) = _ht(0);
        assertTrue(v.verifyHypertreeView(keyId, context, hm, hs));
    }

    /// A second deployment with the same registered key rejects the fixture signatures once the caller
    /// builds the context for that deployment, and nothing is recorded there.
    function test_signaturesDoNotTransferToAnotherDeployment() public {
        V other = new V();
        assertTrue(address(other) != address(v));
        bytes32 k2 = _registerFixtureKey(other);
        assertEq(k2, keyId);
        bytes memory otherCtx = _contextFor(uint64(block.chainid), address(other));
        for (uint256 i = 0; i < 4; i++) {
            (bytes memory m, V.XmssSig memory s) = _xmss(i);
            assertFalse(other.verifyXmssView(k2, otherCtx, m, s));
            vm.expectRevert(V.InvalidSignature.selector);
            other.verifyAndConsumeXmss(k2, otherCtx, m, s);
            assertFalse(other.isLeafConsumed(k2, s.leaf));
        }
        for (uint256 i = 0; i < 3; i++) {
            (bytes memory hm, V.HypertreeSig memory hs) = _ht(i);
            assertFalse(other.verifyHypertreeView(k2, otherCtx, hm, hs));
            vm.expectRevert(V.InvalidSignature.selector);
            other.verifyAndRecordHypertree(k2, otherCtx, hm, hs);
        }
    }

    /// The same deployment address on another chain id gives a different context, so signatures fail.
    function test_signaturesDoNotTransferToAnotherChainId() public {
        uint64 otherChain = uint64(block.chainid) + 1;
        vm.chainId(otherChain);
        bytes memory otherCtx = _contextFor(otherChain, address(v));
        assertTrue(keccak256(otherCtx) != keccak256(context));
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        assertFalse(v.verifyXmssView(keyId, otherCtx, m, s));
        vm.expectRevert(V.InvalidSignature.selector);
        v.verifyAndConsumeXmss(keyId, otherCtx, m, s);
        (bytes memory hm, V.HypertreeSig memory hs) = _ht(0);
        assertFalse(v.verifyHypertreeView(keyId, otherCtx, hm, hs));
    }
}
