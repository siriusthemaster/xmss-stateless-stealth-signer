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

    function computeKeyId(
        bytes32 xmssRoot,
        bytes32 xmssPubSeed,
        uint8 xmssHeight,
        bytes32 htRoot,
        bytes32 htPubSeed,
        uint8 htLayerHeight,
        uint8 htLayers
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                "pq-leafguard/key-id/v2",
                xmssRoot,
                xmssPubSeed,
                xmssHeight,
                htRoot,
                htPubSeed,
                htLayerHeight,
                htLayers
            )
        );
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
        keyId = computeKeyId(xmssRoot, xmssPubSeed, xmssHeight, htRoot, htPubSeed, htLayerHeight, htLayers);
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

    function xmssDigest(bytes32 keyId, bytes calldata context, bytes calldata message) public pure returns (bytes32) {
        return _digest("pq-leafguard/digest/xmss/v1", keyId, context, message);
    }

    function hypertreeDigestOf(bytes32 keyId, bytes calldata context, bytes calldata message)
        public
        pure
        returns (bytes32)
    {
        return _digest("pq-leafguard/digest/hypertree/v1", keyId, context, message);
    }

    /// @dev Mirrors the SDK digest byte-for-byte. Does not read chain id or address(this) itself;
    ///      callers MUST place chain id and verifier address inside `context`.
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

    /// @dev Pack RFC 8391 ADRS (8 big-endian uint32 words) into a single uint256 word.
    ///      Word layout: [0:layer][1:tree_hi][2:tree_lo][3:typ][4:ots][5:chain/h][6:hash/idx][7:keyAndMask]
    function _adrsBase(uint256 layer, uint256 tree, uint256 typ, uint256 ots) internal pure returns (uint256) {
        return ((layer & 0xffffffff) << 224) | ((tree & 0xffffffffffffffff) << 160) | ((typ & 0xffffffff) << 128)
            | ((ots & 0xffffffff) << 96);
    }

    /// @dev WOTS+ chain from `from` for `steps` steps using zero-allocation scratch-buffer keccak256.
    function _chain(bytes32 x, uint256 from, uint256 steps, bytes32 seed, uint256 adrsWithChain)
        internal
        pure
        returns (bytes32 tmp)
    {
        tmp = x;
        uint256 end = from + steps;
        if (end > 16) end = 16;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            for { let i := from } lt(i, end) { i := add(i, 1) } {
                let a := or(adrsWithChain, shl(32, and(i, 0xffffffff)))
                // key = PRF(seed, a | 0)
                mstore(ptr, 3)
                mstore(add(ptr, 0x20), seed)
                mstore(add(ptr, 0x40), a)
                let key := keccak256(ptr, 0x60)
                // bm = PRF(seed, a | 1)
                mstore(add(ptr, 0x40), or(a, 1))
                let bm := keccak256(ptr, 0x60)
                // tmp = F(key, tmp ^ bm)
                mstore(ptr, 0)
                mstore(add(ptr, 0x20), key)
                mstore(add(ptr, 0x40), xor(tmp, bm))
                tmp := keccak256(ptr, 0x60)
            }
        }
    }

    function _digits(bytes32 digest, uint8[67] memory d) internal pure {
        uint256 csum = 0;
        unchecked {
            for (uint256 i = 0; i < 32; i++) {
                uint8 b = uint8(digest[i]);
                uint8 hi = b >> 4;
                uint8 lo = b & 0x0f;
                d[2 * i] = hi;
                d[2 * i + 1] = lo;
                csum += (15 - hi) + (15 - lo);
            }
            csum <<= 4;
            d[64] = uint8(csum >> 12) & 0x0f;
            d[65] = uint8(csum >> 8) & 0x0f;
            d[66] = uint8(csum >> 4) & 0x0f;
        }
    }

    function _randHash(bytes32 left, bytes32 right, bytes32 seed, uint256 adrsNoMask)
        internal
        pure
        returns (bytes32 out)
    {
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            // key = PRF(seed, adrs | 0)
            mstore(ptr, 3)
            mstore(add(ptr, 0x20), seed)
            mstore(add(ptr, 0x40), adrsNoMask)
            let key := keccak256(ptr, 0x60)
            // bm0 = PRF(seed, adrs | 1)
            mstore(add(ptr, 0x40), or(adrsNoMask, 1))
            let bm0 := keccak256(ptr, 0x60)
            // bm1 = PRF(seed, adrs | 2)
            mstore(add(ptr, 0x40), or(adrsNoMask, 2))
            let bm1 := keccak256(ptr, 0x60)
            // H(1, key, left ^ bm0, right ^ bm1)
            mstore(ptr, 1)
            mstore(add(ptr, 0x20), key)
            mstore(add(ptr, 0x40), xor(left, bm0))
            mstore(add(ptr, 0x60), xor(right, bm1))
            out := keccak256(ptr, 0x80)
        }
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
        uint256 base = _adrsBase(layer, tree, 0, ots);
        bytes32[67] memory nodes;
        unchecked {
            for (uint256 i = 0; i < WOTS_LEN; i++) {
                uint256 a = base | (i << 64);
                bytes32 part = bytes32(sig[sigOffset + i * 32:sigOffset + (i + 1) * 32]);
                nodes[i] = _chain(part, d[i], 15 - d[i], pubSeed, a);
            }
        }
        return _ltree(nodes, pubSeed, layer, tree, ots);
    }

    function _ltree(bytes32[67] memory nodes, bytes32 seed, uint256 layer, uint256 tree, uint256 ots)
        internal
        pure
        returns (bytes32)
    {
        uint256 base = _adrsBase(layer, tree, 1, ots);
        uint256 len = WOTS_LEN;
        uint256 height = 0;
        unchecked {
            while (len > 1) {
                uint256 hBase = base | (height << 64);
                uint256 half = len >> 1;
                for (uint256 i = 0; i < half; i++) {
                    nodes[i] = _randHash(nodes[2 * i], nodes[2 * i + 1], seed, hBase | (i << 32));
                }
                if (len & 1 == 1) nodes[half] = nodes[len - 1];
                len = (len + 1) >> 1;
                height++;
            }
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
        uint256 base = _adrsBase(layer, tree, 2, 0);
        unchecked {
            for (uint256 j = 0; j < h; j++) {
                uint256 a = base | (j << 64) | ((idx >> (j + 1)) << 32);
                bytes32 sib = path[pathOffset + j];
                node = ((idx >> j) & 1) == 0 ? _randHash(node, sib, seed, a) : _randHash(sib, node, seed, a);
            }
        }
        return node;
    }
}
