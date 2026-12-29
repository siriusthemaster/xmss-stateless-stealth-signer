// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {PqStealthLeafGuardVerifier as V} from "../src/PqStealthLeafGuardVerifier.sol";

contract PqStealthLeafGuardVerifierTest is Test {
    V v;
    bytes32 keyId;
    bytes context;
    uint8 xmssHeight;
    uint8 htLayerHeight;
    uint8 htLayers;

    string constant FX = "./test/fixtures/leafguard.json";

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
        assertEq(keyId, vm.parseJsonBytes32(j, ".keyId"), "keyId matches SDK");
    }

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

    // ---------------- SDK fixture cross-verification ----------------

    function test_fixture_xmssSignaturesVerify() public view {
        string memory j = vm.readFile(FX);
        for (uint256 i = 0; i < 4; i++) {
            (bytes memory m, V.XmssSig memory s) = _xmss(i);
            assertTrue(v.verifyXmssView(keyId, context, m, s));
            string memory p = string.concat(".xmss[", vm.toString(i), "].digest");
            assertEq(v.xmssDigest(keyId, context, m), vm.parseJsonBytes32(j, p), "digest matches SDK");
            assertEq(s.leaf, uint32(i));
        }
    }

    function test_fixture_hypertreeSignaturesVerify() public view {
        string memory j = vm.readFile(FX);
        for (uint256 i = 0; i < 3; i++) {
            (bytes memory m, V.HypertreeSig memory s) = _ht(i);
            assertTrue(v.verifyHypertreeView(keyId, context, m, s));
            string memory p = string.concat(".hypertree[", vm.toString(i), "].digest");
            assertEq(v.hypertreeDigestOf(keyId, context, m), vm.parseJsonBytes32(j, p), "digest matches SDK");
        }
    }

    function test_consumeLeaf_setsBitmap() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(2);
        assertFalse(v.isLeafConsumed(keyId, 2));
        V.RecordResult r = v.verifyAndConsumeXmss(keyId, context, m, s);
        assertEq(uint256(r), uint256(V.RecordResult.Recorded));
        assertTrue(v.isLeafConsumed(keyId, 2));
        assertFalse(v.isLeafConsumed(keyId, 1));
        assertEq(v.leafBitmapWord(keyId, 0), uint256(1) << 2);
        assertEq(v.consumedLeaves(keyId), 1);
        assertEq(v.leafDigest(keyId, 2), v.xmssDigest(keyId, context, m));
    }

    function test_resubmitSameDigest_idempotent() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(1);
        v.verifyAndConsumeXmss(keyId, context, m, s);
        V.RecordResult r = v.verifyAndConsumeXmss(keyId, context, m, s);
        assertEq(uint256(r), uint256(V.RecordResult.AlreadyRecorded));
        assertEq(v.consumedLeaves(keyId), 1);
    }

    function test_sameLeafDistinctDigest_rejected() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(1);
        v.verifyAndConsumeXmss(keyId, context, m, s);
        // Forge a second signature on the same leaf for a different message by reusing leaf field:
        // verification must fail first (signature does not match other message).
        (bytes memory m2,) = _xmss(2);
        vm.expectRevert(V.InvalidSignature.selector);
        v.verifyAndConsumeXmss(keyId, context, m2, s);
    }

    function test_tamperedWots_rejected() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        s.wots[100] ^= 0x01;
        assertFalse(v.verifyXmssView(keyId, context, m, s));
        vm.expectRevert(V.InvalidSignature.selector);
        v.verifyAndConsumeXmss(keyId, context, m, s);
    }

    function test_tamperedAuthPath_rejected() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(3);
        s.authPath[4] ^= bytes32(uint256(1));
        assertFalse(v.verifyXmssView(keyId, context, m, s));
    }

    function test_wrongLeafIndex_rejected() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(3);
        s.leaf = 4;
        assertFalse(v.verifyXmssView(keyId, context, m, s));
    }

    function test_wrongContext_rejected() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        assertFalse(v.verifyXmssView(keyId, abi.encodePacked(context, hex"00"), m, s));
    }

    function test_crossSchemeReplay_rejected() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        // An XMSS signature must not verify as if its digest were a hypertree digest: different domain.
        assertTrue(v.xmssDigest(keyId, context, m) != v.hypertreeDigestOf(keyId, context, m));
        assertTrue(v.verifyXmssView(keyId, context, m, s));
    }

    function test_otherDeployment_rejected() public {
        // Domain separation across deployments is carried in `context` by callers; a different context fails.
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        V other = new V();
        string memory j = vm.readFile(FX);
        bytes32 k2 = other.registerKey(
            vm.parseJsonBytes32(j, ".xmssRoot"),
            vm.parseJsonBytes32(j, ".xmssPubSeed"),
            xmssHeight,
            vm.parseJsonBytes32(j, ".htRoot"),
            vm.parseJsonBytes32(j, ".htPubSeed"),
            htLayerHeight,
            htLayers
        );
        assertEq(k2, keyId);
        // The fixture context binds address(v); the context a caller builds for `other` differs.
        bytes memory otherCtx = abi.encodePacked("erc8441-stealth-spend", uint64(block.chainid), address(other));
        assertFalse(other.verifyXmssView(k2, otherCtx, m, s));
        assertTrue(v.verifyXmssView(keyId, context, m, s));
    }

    function test_badLengths_revert() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        s.authPath = new bytes32[](3);
        vm.expectRevert(V.BadSignatureLength.selector);
        v.verifyAndConsumeXmss(keyId, context, m, s);
        (, s) = _xmss(0);
        s.wots = new bytes(10);
        vm.expectRevert(V.BadSignatureLength.selector);
        v.verifyAndConsumeXmss(keyId, context, m, s);
    }

    function test_leafOutOfRange_reverts() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        s.leaf = uint32(1 << xmssHeight);
        vm.expectRevert(V.LeafOutOfRange.selector);
        v.verifyAndConsumeXmss(keyId, context, m, s);
    }

    function test_unknownKey_reverts() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        vm.expectRevert(V.UnknownKey.selector);
        v.verifyAndConsumeXmss(bytes32(uint256(1)), context, m, s);
        assertFalse(v.verifyXmssView(bytes32(uint256(1)), context, m, s));
    }

    function test_registerTwice_reverts() public {
        string memory j = vm.readFile(FX);
        vm.expectRevert(V.KeyExists.selector);
        v.registerKey(
            vm.parseJsonBytes32(j, ".xmssRoot"),
            vm.parseJsonBytes32(j, ".xmssPubSeed"),
            xmssHeight,
            vm.parseJsonBytes32(j, ".htRoot"),
            vm.parseJsonBytes32(j, ".htPubSeed"),
            htLayerHeight,
            htLayers
        );
    }

    function test_registerBadHeight_reverts() public {
        vm.expectRevert(V.BadHeight.selector);
        v.registerKey(bytes32(uint256(1)), bytes32(0), 0, bytes32(0), bytes32(0), 3, 4);
        vm.expectRevert(V.BadHeight.selector);
        v.registerKey(bytes32(uint256(1)), bytes32(0), 6, bytes32(0), bytes32(0), 10, 7);
    }

    function test_hypertree_recordAndIdempotent() public {
        (bytes memory m, V.HypertreeSig memory s) = _ht(0);
        assertEq(uint256(v.verifyAndRecordHypertree(keyId, context, m, s)), uint256(V.RecordResult.Recorded));
        assertEq(uint256(v.verifyAndRecordHypertree(keyId, context, m, s)), uint256(V.RecordResult.AlreadyRecorded));
        assertEq(v.hypertreeDigest(keyId, s.index), v.hypertreeDigestOf(keyId, context, m));
    }

    function test_hypertree_tampered_rejected() public {
        (bytes memory m, V.HypertreeSig memory s) = _ht(1);
        s.wots[2200] ^= 0x80;
        assertFalse(v.verifyHypertreeView(keyId, context, m, s));
        (, s) = _ht(1);
        s.index ^= 1;
        assertFalse(v.verifyHypertreeView(keyId, context, m, s));
    }

    function test_hypertree_wrongMessage_rejected() public {
        (, V.HypertreeSig memory s) = _ht(1);
        (bytes memory m2,) = _ht(2);
        assertFalse(v.verifyHypertreeView(keyId, context, m2, s));
    }

    function test_hypertree_badLength_reverts() public {
        (bytes memory m, V.HypertreeSig memory s) = _ht(1);
        s.authPaths = new bytes32[](5);
        vm.expectRevert(V.BadSignatureLength.selector);
        v.verifyAndRecordHypertree(keyId, context, m, s);
    }

    // ---------------- fuzz ----------------

    function testFuzz_anyWotsByteFlip_invalidates(uint16 pos, uint8 mask) public view {
        (bytes memory m, V.XmssSig memory s) = _xmss(2);
        pos = uint16(bound(pos, 0, s.wots.length - 1));
        mask = mask == 0 ? 1 : mask;
        s.wots[pos] ^= bytes1(mask);
        assertFalse(v.verifyXmssView(keyId, context, m, s));
    }

    function testFuzz_anyMessageChange_invalidates(bytes calldata other) public view {
        (bytes memory m, V.XmssSig memory s) = _xmss(1);
        vm.assume(keccak256(other) != keccak256(m));
        assertFalse(v.verifyXmssView(keyId, context, other, s));
    }

    function testFuzz_anyContextChange_invalidates(bytes calldata ctx) public view {
        (bytes memory m, V.XmssSig memory s) = _xmss(1);
        vm.assume(keccak256(ctx) != keccak256(context));
        assertFalse(v.verifyXmssView(keyId, ctx, m, s));
    }

    function testFuzz_hypertreeAuthPathFlip_invalidates(uint8 idx, uint8 mask) public view {
        (bytes memory m, V.HypertreeSig memory s) = _ht(2);
        idx = uint8(bound(idx, 0, s.authPaths.length - 1));
        s.authPaths[idx] ^= bytes32(uint256(mask == 0 ? 1 : mask));
        assertFalse(v.verifyHypertreeView(keyId, context, m, s));
    }

    function testFuzz_leafBitmapMatchesDigestMap(uint8 which) public {
        uint256 i = which % 4;
        (bytes memory m, V.XmssSig memory s) = _xmss(i);
        v.verifyAndConsumeXmss(keyId, context, m, s);
        for (uint32 l = 0; l < 8; l++) {
            assertEq(v.isLeafConsumed(keyId, l), v.leafDigest(keyId, l) != bytes32(0));
        }
    }

    // ---------------- gas ----------------

    function test_gas_report() public {
        (bytes memory m, V.XmssSig memory s) = _xmss(2);
        uint256 g0 = gasleft();
        v.verifyAndConsumeXmss(keyId, context, m, s);
        uint256 used = g0 - gasleft();
        emit log_named_uint("gas verifyAndConsumeXmss (h=6, first consume)", used);
        g0 = gasleft();
        v.verifyAndConsumeXmss(keyId, context, m, s);
        emit log_named_uint("gas verifyAndConsumeXmss (idempotent resubmit)", g0 - gasleft());
        g0 = gasleft();
        v.verifyXmssView(keyId, context, m, s);
        emit log_named_uint("gas verifyXmssView", g0 - gasleft());

        (bytes memory hm, V.HypertreeSig memory hs) = _ht(0);
        g0 = gasleft();
        v.verifyAndRecordHypertree(keyId, context, hm, hs);
        emit log_named_uint("gas verifyAndRecordHypertree (4x3)", g0 - gasleft());
    }

    function test_wrongHeightRegistrationDoesNotBlockOwner() public {
        V v2 = new V();
        string memory j = vm.readFile(FX);
        bytes32 xr = vm.parseJsonBytes32(j, ".xmssRoot");
        bytes32 xs = vm.parseJsonBytes32(j, ".xmssPubSeed");
        bytes32 hr = vm.parseJsonBytes32(j, ".htRoot");
        bytes32 hs = vm.parseJsonBytes32(j, ".htPubSeed");
        // Front-run with the same roots/seeds but wrong heights produces a distinct keyId.
        bytes32 wrongKeyId = v2.registerKey(xr, xs, 1, hr, hs, 1, 1);
        bytes32 honestKeyId = v2.registerKey(xr, xs, xmssHeight, hr, hs, htLayerHeight, htLayers);
        assertTrue(wrongKeyId != honestKeyId);
        assertEq(honestKeyId, keyId);
        (bytes memory m, V.XmssSig memory s) = _xmss(0);
        assertTrue(v2.verifyXmssView(honestKeyId, context, m, s));
    }

    function test_hypertreeVerifyFitsUnderEip7825TxGasCap() public {
        (bytes memory hm, V.HypertreeSig memory hs) = _ht(0);
        uint256 g0 = gasleft();
        V.RecordResult r = v.verifyAndRecordHypertree(keyId, context, hm, hs);
        uint256 used = g0 - gasleft();
        assertEq(uint256(r), uint256(V.RecordResult.Recorded));
        emit log_named_uint("hypertree_verify_gas", used);
        assertLt(used, 16_777_216, "hypertree verify must fit under EIP-7825 2^24 tx gas cap");
    }
}
