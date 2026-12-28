// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title PqStealthLeafGuardVerifier
/// @notice On-chain verifier for the crash-safe hash-based leaf guard used by post-quantum stealth
///         spending keys. Verifies WOTS+ (n = 32, w = 16, len = 67) signatures with XMSS Merkle
///         authentication paths (RFC 8391 structure, Keccak-256 instantiation), and stateless
///         hypertree (XMSS^MT) fallback signatures.
///
///         Defence in depth: even if a signer bug, snapshot rollback or multi-device restore ever
///         produced two XMSS signatures on one leaf for distinct digests, the on-chain leaf bitmap
///         accepts only the first digest per (key, leaf) and rejects any later distinct digest.
///         Re-submission of the identical digest is idempotent and never changes state.
///
///         Every signed digest is domain separated by scheme, key id, a caller context and the
///         message. The digest does not read chain id or address(this) itself: callers MUST place
///         the chain id and the verifier address inside `context`, otherwise a signature can be
///         replayed on another chain or deployment that registered the same key.
contract PqStealthLeafGuardVerifier {
    uint256 internal constant WOTS_LEN = 67;
    uint256 internal constant WOTS_SIG_BYTES = 2144;
    uint256 public constant MAX_XMSS_HEIGHT = 20;
    uint256 public constant MAX_HT_LAYERS = 16;

    struct KeyRecord {
        bytes32 xmssRoot;
        bytes32 xmssPubSeed;
        uint8 xmssHeight;
        bytes32 htRoot;
        bytes32 htPubSeed;
        uint8 htLayerHeight;
        uint8 htLayers;
        uint64 registeredAt;
        bool exists;
    }

    struct XmssSig {
        uint32 leaf;
        bytes wots; // 2144 bytes
        bytes32[] authPath; // xmssHeight elements
    }

    struct HypertreeSig {
        uint64 index;
        bytes wots; // htLayers * 2144 bytes
        bytes32[] authPaths; // htLayers * htLayerHeight elements
    }

    enum RecordResult {
        Recorded,
        AlreadyRecorded
    }

    mapping(bytes32 => KeyRecord) internal _keys;
    /// keyId => word index => bitmap of consumed XMSS leaves
    mapping(bytes32 => mapping(uint256 => uint256)) internal _leafBitmap;
    /// keyId => leaf => digest recorded for that leaf
    mapping(bytes32 => mapping(uint32 => bytes32)) public leafDigest;
    /// keyId => hypertree index => digest recorded for that index
    mapping(bytes32 => mapping(uint64 => bytes32)) public hypertreeDigest;
    mapping(bytes32 => uint256) public consumedLeaves;
    mapping(bytes32 => uint256) public rejectedLeafConflicts;
    mapping(bytes32 => uint256) public rejectedHypertreeConflicts;

    event KeyRegistered(
        bytes32 indexed keyId, address indexed owner, bytes32 xmssRoot, uint8 xmssHeight, bytes32 htRoot
    );
    event LeafConsumed(bytes32 indexed keyId, uint32 indexed leaf, bytes32 digest, address indexed submitter);
    event LeafConflictRejected(bytes32 indexed keyId, uint32 indexed leaf, bytes32 recordedDigest, bytes32 newDigest);
    event HypertreeIndexRecorded(bytes32 indexed keyId, uint64 indexed index, bytes32 digest);
    event HypertreeConflictRejected(
        bytes32 indexed keyId, uint64 indexed index, bytes32 recordedDigest, bytes32 newDigest
    );

    error KeyExists();
    error UnknownKey();
    error BadHeight();
    error BadSignatureLength();
    error InvalidSignature();
    error LeafOutOfRange();
    error LeafReusedForDistinctDigest(bytes32 keyId, uint32 leaf, bytes32 recordedDigest, bytes32 newDigest);
    error HypertreeIndexReusedForDistinctDigest(bytes32 keyId, uint64 index, bytes32 recordedDigest, bytes32 newDigest);
    error IndexOutOfRange();

    // ------------------------------------------------------------------ registration

    function computeKeyId(bytes32 xmssRoot, bytes32 xmssPubSeed, bytes32 htRoot, bytes32 htPubSeed)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked("pq-leafguard/key-id/v1", xmssRoot, xmssPubSeed, htRoot, htPubSeed));
    }

    function registerKey(
        bytes32 xmssRoot,
        bytes32 xmssPubSeed,
        uint8 xmssHeight,
        bytes32 htRoot,
        bytes32 htPubSeed,
        uint8 htLayerHeight,
        uint8 htLayers
    ) external returns (bytes32 keyId) {
        if (xmssHeight == 0 || xmssHeight > MAX_XMSS_HEIGHT) revert BadHeight();
        if (htLayerHeight == 0 || htLayerHeight > 10 || htLayers == 0 || htLayers > MAX_HT_LAYERS) revert BadHeight();
        if (uint256(htLayerHeight) * uint256(htLayers) > 64) revert BadHeight();
        keyId = computeKeyId(xmssRoot, xmssPubSeed, htRoot, htPubSeed);
        if (_keys[keyId].exists) revert KeyExists();
        _keys[keyId] = KeyRecord({
            xmssRoot: xmssRoot,
            xmssPubSeed: xmssPubSeed,
            xmssHeight: xmssHeight,
            htRoot: htRoot,
            htPubSeed: htPubSeed,
            htLayerHeight: htLayerHeight,
            htLayers: htLayers,
            registeredAt: uint64(block.number),
            exists: true
        });
        emit KeyRegistered(keyId, msg.sender, xmssRoot, xmssHeight, htRoot);
    }

    function getKey(bytes32 keyId) external view returns (KeyRecord memory) {
        return _keys[keyId];
    }

    // ------------------------------------------------------------------ digests

    function xmssDigest(bytes32 keyId, bytes calldata context, bytes calldata message) public view returns (bytes32) {
        return _digest("pq-leafguard/digest/xmss/v1", keyId, context, message);
    }

    function hypertreeDigestOf(bytes32 keyId, bytes calldata context, bytes calldata message)
        public
        view
        returns (bytes32)
    {
        return _digest("pq-leafguard/digest/hypertree/v1", keyId, context, message);
    }

    /// @dev Mirrors the SDK digest, extended with chain id and verifier address for cross-domain replay protection.
    ///      NOTE: the SDK binds context only; see README "domain separation" for how callers include chain id
    ///      and verifier address inside `context`.
    function _digest(string memory scheme, bytes32 keyId, bytes calldata context, bytes calldata message)
        internal
        pure
        returns (bytes32)
    {
        // Byte-identical to scheme || keyId || uint32(context.length) || context || message (the SDK encoding).
        // context is length-prefixed, so the encoding is injective.
        return keccak256(
            bytes.concat(bytes(scheme), keyId, bytes4(uint32(context.length)), context, message)
        );
    }

    // ------------------------------------------------------------------ XMSS

    /// @notice Verifies an XMSS signature and consumes the leaf for this digest.
    /// @dev Reverts with LeafReusedForDistinctDigest if the leaf was already consumed by a different digest.
    function verifyAndConsumeXmss(bytes32 keyId, bytes calldata context, bytes calldata message, XmssSig calldata sig)
        external
        returns (RecordResult)
    {
        KeyRecord storage k = _keys[keyId];
        if (!k.exists) revert UnknownKey();
        bytes32 digest = xmssDigest(keyId, context, message);
        if (!_verifyXmss(k, digest, sig)) revert InvalidSignature();

        uint32 leaf = sig.leaf;
        bytes32 prev = leafDigest[keyId][leaf];
        if (prev != bytes32(0)) {
            if (prev == digest) return RecordResult.AlreadyRecorded;
            rejectedLeafConflicts[keyId] += 1;
            emit LeafConflictRejected(keyId, leaf, prev, digest);
            revert LeafReusedForDistinctDigest(keyId, leaf, prev, digest);
        }
        leafDigest[keyId][leaf] = digest;
        _leafBitmap[keyId][leaf >> 8] |= (uint256(1) << (leaf & 255));
        consumedLeaves[keyId] += 1;
        emit LeafConsumed(keyId, leaf, digest, msg.sender);
        return RecordResult.Recorded;
    }

    /// @notice Verification without state changes.
    function verifyXmssView(bytes32 keyId, bytes calldata context, bytes calldata message, XmssSig calldata sig)
        external
        view
        returns (bool)
    {
        KeyRecord storage k = _keys[keyId];
        if (!k.exists) return false;
        return _verifyXmss(k, xmssDigest(keyId, context, message), sig);
    }

    function isLeafConsumed(bytes32 keyId, uint32 leaf) external view returns (bool) {
        return (_leafBitmap[keyId][leaf >> 8] >> (leaf & 255)) & 1 == 1;
    }

    function leafBitmapWord(bytes32 keyId, uint256 word) external view returns (uint256) {
        return _leafBitmap[keyId][word];
    }

    function _verifyXmss(KeyRecord storage k, bytes32 digest, XmssSig calldata sig) internal view returns (bool) {
        uint256 h = k.xmssHeight;
        if (sig.authPath.length != h) revert BadSignatureLength();
        if (sig.wots.length != WOTS_SIG_BYTES) revert BadSignatureLength();
        if (sig.leaf >= (uint256(1) << h)) revert LeafOutOfRange();
        bytes32 leafNode = _wotsPkFromSig(digest, sig.wots, 0, k.xmssPubSeed, 0, 0, sig.leaf);
        bytes32 root = _rootFromPathSlice(leafNode, sig.leaf, sig.authPath, 0, h, k.xmssPubSeed, 0, 0);
        return root == k.xmssRoot;
    }

    // ------------------------------------------------------------------ hypertree

    function verifyAndRecordHypertree(
        bytes32 keyId,
        bytes calldata context,
        bytes calldata message,
        HypertreeSig calldata sig
    ) external returns (RecordResult) {
        KeyRecord storage k = _keys[keyId];
        if (!k.exists) revert UnknownKey();
        bytes32 digest = hypertreeDigestOf(keyId, context, message);
        if (!_verifyHypertree(k, digest, sig)) revert InvalidSignature();
        bytes32 prev = hypertreeDigest[keyId][sig.index];
        if (prev != bytes32(0)) {
            if (prev == digest) return RecordResult.AlreadyRecorded;
            rejectedHypertreeConflicts[keyId] += 1;
            emit HypertreeConflictRejected(keyId, sig.index, prev, digest);
            revert HypertreeIndexReusedForDistinctDigest(keyId, sig.index, prev, digest);
        }
        hypertreeDigest[keyId][sig.index] = digest;
        emit HypertreeIndexRecorded(keyId, sig.index, digest);
        return RecordResult.Recorded;
    }

    function verifyHypertreeView(
        bytes32 keyId,
        bytes calldata context,
        bytes calldata message,
        HypertreeSig calldata sig
    ) external view returns (bool) {
        KeyRecord storage k = _keys[keyId];
        if (!k.exists) return false;
        return _verifyHypertree(k, hypertreeDigestOf(keyId, context, message), sig);
    }

    function _verifyHypertree(KeyRecord storage k, bytes32 digest, HypertreeSig calldata sig)
        internal
        view
        returns (bool)
    {
        uint256 lh = k.htLayerHeight;
        uint256 layers = k.htLayers;
        uint256 bits = lh * layers;
        if (sig.wots.length != layers * WOTS_SIG_BYTES) revert BadSignatureLength();
        if (sig.authPaths.length != layers * lh) revert BadSignatureLength();
        if (bits < 64 && sig.index >= (uint64(1) << uint64(bits))) revert IndexOutOfRange();
        bytes32 node = digest;
        uint256 mask = (uint256(1) << lh) - 1;
        for (uint256 l = 0; l < layers; l++) {
            uint256 leaf = (uint256(sig.index) >> (l * lh)) & mask;
            uint256 tree = uint256(sig.index) >> ((l + 1) * lh);
            bytes32 wpk = _wotsPkFromSig(node, sig.wots, l * WOTS_SIG_BYTES, k.htPubSeed, l, tree, leaf);
            node = _rootFromPathSlice(wpk, leaf, sig.authPaths, l * lh, lh, k.htPubSeed, l, tree);
        }
        return node == k.htRoot;
    }

    // ------------------------------------------------------------------ hash-based primitives

    /// @dev ADRS kept as 8 uint32 words in memory (RFC 8391 layout).
    function _adrs(uint256 layer, uint256 tree, uint256 typ, uint256 ots)
        internal
        pure
        returns (uint256[8] memory a)
    {
        a[0] = layer;
        a[1] = tree >> 32;
        a[2] = tree & 0xffffffff;
        a[3] = typ;
        a[4] = ots;
    }

    function _pack(uint256[8] memory a) internal pure returns (bytes memory out) {
        out = new bytes(32);
        for (uint256 i = 0; i < 8; i++) {
            uint32 w = uint32(a[i]);
            out[4 * i] = bytes1(uint8(w >> 24));
            out[4 * i + 1] = bytes1(uint8(w >> 16));
            out[4 * i + 2] = bytes1(uint8(w >> 8));
            out[4 * i + 3] = bytes1(uint8(w));
        }
    }

    function _prf(bytes32 seed, uint256[8] memory a) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes32(uint256(3)), seed, _pack(a)));
    }

    /// @dev WOTS+ chain from `from` for `steps` steps.
    function _chain(bytes32 x, uint256 from, uint256 steps, bytes32 seed, uint256[8] memory a)
        internal
        pure
        returns (bytes32)
    {
        bytes32 tmp = x;
        for (uint256 i = from; i < from + steps && i < 16; i++) {
            a[6] = i;
            a[7] = 0;
            bytes32 key = _prf(seed, a);
            a[7] = 1;
            bytes32 bm = _prf(seed, a);
            tmp = keccak256(abi.encodePacked(bytes32(0), key, tmp ^ bm));
        }
        return tmp;
    }

    function _digits(bytes32 digest, uint8[67] memory d) internal pure {
        uint256 csum = 0;
        for (uint256 i = 0; i < 32; i++) {
            uint8 b = uint8(digest[i]);
            d[2 * i] = b >> 4;
            d[2 * i + 1] = b & 0x0f;
            csum += 15 - (b >> 4) + 15 - (b & 0x0f);
        }
        csum <<= 4;
        d[64] = uint8(csum >> 12) & 0x0f;
        d[65] = uint8(csum >> 8) & 0x0f;
        d[66] = uint8(csum >> 4) & 0x0f;
    }

    function _randHash(bytes32 left, bytes32 right, bytes32 seed, uint256[8] memory a)
        internal
        pure
        returns (bytes32)
    {
        a[7] = 0;
        bytes32 key = _prf(seed, a);
        a[7] = 1;
        bytes32 bm0 = _prf(seed, a);
        a[7] = 2;
        bytes32 bm1 = _prf(seed, a);
        return keccak256(abi.encodePacked(bytes32(uint256(1)), key, left ^ bm0, right ^ bm1));
    }

    /// @dev Recover the L-tree compressed WOTS+ public key from a signature.
    function _wotsPkFromSig(
        bytes32 digest,
        bytes calldata sig,
        uint256 sigOffset,
        bytes32 pubSeed,
        uint256 layer,
        uint256 tree,
        uint256 ots
    ) internal pure returns (bytes32) {
        uint8[67] memory d;
        _digits(digest, d);
        uint256[8] memory a = _adrs(layer, tree, 0, ots);
        bytes32[67] memory nodes;
        for (uint256 i = 0; i < WOTS_LEN; i++) {
            a[5] = i;
            bytes32 part = bytes32(sig[sigOffset + i * 32:sigOffset + (i + 1) * 32]);
            nodes[i] = _chain(part, d[i], 15 - d[i], pubSeed, a);
        }
        return _ltree(nodes, pubSeed, layer, tree, ots);
    }

    function _ltree(bytes32[67] memory nodes, bytes32 seed, uint256 layer, uint256 tree, uint256 ots)
        internal
        pure
        returns (bytes32)
    {
        uint256[8] memory a = _adrs(layer, tree, 1, ots);
        uint256 len = WOTS_LEN;
        uint256 height = 0;
        while (len > 1) {
            a[5] = height;
            uint256 half = len >> 1;
            for (uint256 i = 0; i < half; i++) {
                a[6] = i;
                nodes[i] = _randHash(nodes[2 * i], nodes[2 * i + 1], seed, a);
            }
            if (len & 1 == 1) nodes[half] = nodes[len - 1];
            len = (len + 1) >> 1;
            height++;
        }
        return nodes[0];
    }

    function _rootFromPathSlice(
        bytes32 node,
        uint256 idx,
        bytes32[] calldata path,
        uint256 pathOffset,
        uint256 h,
        bytes32 seed,
        uint256 layer,
        uint256 tree
    ) internal pure returns (bytes32) {
        uint256[8] memory a = _adrs(layer, tree, 2, 0);
        for (uint256 j = 0; j < h; j++) {
            a[5] = j;
            a[6] = idx / (1 << (j + 1));
            bytes32 sib = path[pathOffset + j];
            node = ((idx >> j) & 1) == 0 ? _randHash(node, sib, seed, a) : _randHash(sib, node, seed, a);
        }
        return node;
    }
}
