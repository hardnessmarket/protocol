// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @notice RFC 9380 section 5: `expand_message_xmd` with SHA-256 or SHA-512, and `hash_to_field` for
/// prime fields below 2^256 at k = 128, so L = 48 bytes per element and two elements (count = 2).
/// SHA-256 is the EVM precompile. SHA-512 has no precompile and is implemented here (FIPS 180-4).
library HashToField {
    /// @dev Bytes per field element: ceil((ceil(log2(p)) + 128) / 8) = 48 for any 255- or 256-bit p.
    uint256 internal constant L = 48;

    /// @dev SHA-512 round constants, FIPS 180-4 section 4.2.3. Eighty big-endian 64-bit words.
    bytes private constant K512 = hex"428a2f98d728ae227137449123ef65cdb5c0fbcfec4d3b2fe9b5dba58189dbbc"
        hex"3956c25bf348b53859f111f1b605d019923f82a4af194f9bab1c5ed5da6d8118"
        hex"d807aa98a303024212835b0145706fbe243185be4ee4b28c550c7dc3d5ffb4e2"
        hex"72be5d74f27b896f80deb1fe3b1696b19bdc06a725c71235c19bf174cf692694"
        hex"e49b69c19ef14ad2efbe4786384f25e30fc19dc68b8cd5b5240ca1cc77ac9c65"
        hex"2de92c6f592b02754a7484aa6ea6e4835cb0a9dcbd41fbd476f988da831153b5"
        hex"983e5152ee66dfaba831c66d2db43210b00327c898fb213fbf597fc7beef0ee4"
        hex"c6e00bf33da88fc2d5a79147930aa72506ca6351e003826f142929670a0e6e70"
        hex"27b70a8546d22ffc2e1b21385c26c9264d2c6dfc5ac42aed53380d139d95b3df"
        hex"650a73548baf63de766a0abb3c77b2a881c2c92e47edaee692722c851482353b"
        hex"a2bfe8a14cf10364a81a664bbc423001c24b8b70d0f89791c76c51a30654be30"
        hex"d192e819d6ef5218d69906245565a910f40e35855771202a106aa07032bbd1b8"
        hex"19a4c116b8d2d0c81e376c085141ab532748774cdf8eeb9934b0bcb5e19b48a8"
        hex"391c0cb3c5c95a634ed8aa4ae3418acb5b9cca4f7763e373682e6ff3d6b2b8a3"
        hex"748f82ee5defb2fc78a5636f43172f6084c87814a1f0ab728cc702081a6439ec"
        hex"90befffa23631e28a4506cebde82bde9bef9a3f7b2c67915c67178f2e372532b"
        hex"ca273eceea26619cd186b8c721c0c207eada7dd6cde0eb1ef57d4f7fee6ed178"
        hex"06f067aa72176fba0a637dc5a2c898a6113f9804bef90dae1b710b35131c471b"
        hex"28db77f523047d8432caab7b40c724933c9ebe0a15c9bebc431d67c49c100d4c"
        hex"4cc5d4becb3e42b6597f299cfc657e2a5fcb6fab3ad6faec6c44198c4a475817";

    error ExpandMessageBounds();

    /// @dev `hash_to_field(msg, 2)` over GF(p) with `expand_message_xmd` and SHA-256.
    function sha256Pair(bytes memory message, bytes memory dst, uint256 p)
        internal
        pure
        returns (uint256 u0, uint256 u1)
    {
        bytes memory uniform = expandXmdSha256(message, dst, 2 * L);
        return (reduce(uniform, 0, p), reduce(uniform, L, p));
    }

    /// @dev `hash_to_field(msg, 2)` over GF(p) with `expand_message_xmd` and SHA-512.
    function sha512Pair(bytes memory message, bytes memory dst, uint256 p)
        internal
        pure
        returns (uint256 u0, uint256 u1)
    {
        bytes memory uniform = expandXmdSha512(message, dst, 2 * L);
        return (reduce(uniform, 0, p), reduce(uniform, L, p));
    }

    /// @dev RFC 9380 section 5.3.1 with H = SHA-256: b_in_bytes = 32, s_in_bytes = 64.
    function expandXmdSha256(bytes memory message, bytes memory dst, uint256 length)
        internal
        pure
        returns (bytes memory uniform)
    {
        uint256 ell = (length + 31) / 32;
        require(length != 0 && ell <= 255, ExpandMessageBounds());
        // RFC 9380 section 5.3.3: reduce an oversize DST with the suite's hash before appending its length.
        if (dst.length > 255) dst = abi.encodePacked(sha256(bytes.concat("H2C-OVERSIZE-DST-", dst)));
        bytes memory dstPrime = abi.encodePacked(dst, uint8(dst.length));
        bytes32 b0 = sha256(abi.encodePacked(new bytes(64), message, uint16(length), uint8(0), dstPrime));
        uniform = new bytes(ell * 32);
        bytes32 blockHash = sha256(abi.encodePacked(b0, uint8(1), dstPrime));
        for (uint256 i = 1;; ++i) {
            assembly ("memory-safe") {
                mstore(add(uniform, mul(i, 32)), blockHash)
            }
            if (i == ell) break;
            blockHash = sha256(abi.encodePacked(b0 ^ blockHash, uint8(i + 1), dstPrime));
        }
        assembly ("memory-safe") {
            mstore(uniform, length)
        }
    }

    /// @dev RFC 9380 section 5.3.1 with H = SHA-512: b_in_bytes = 64, s_in_bytes = 128.
    function expandXmdSha512(bytes memory message, bytes memory dst, uint256 length)
        internal
        pure
        returns (bytes memory uniform)
    {
        uint256 ell = (length + 63) / 64;
        require(length != 0 && ell <= 255, ExpandMessageBounds());
        if (dst.length > 255) {
            (bytes32 dstHi, bytes32 dstLo) = sha512(bytes.concat("H2C-OVERSIZE-DST-", dst));
            dst = abi.encodePacked(dstHi, dstLo);
        }
        bytes memory dstPrime = abi.encodePacked(dst, uint8(dst.length));
        (bytes32 b0Hi, bytes32 b0Lo) =
            sha512(abi.encodePacked(new bytes(128), message, uint16(length), uint8(0), dstPrime));
        uniform = new bytes(ell * 64);
        (bytes32 hi, bytes32 lo) = sha512(abi.encodePacked(b0Hi, b0Lo, uint8(1), dstPrime));
        for (uint256 i = 1;; ++i) {
            assembly ("memory-safe") {
                let at := add(uniform, sub(mul(i, 64), 32))
                mstore(at, hi)
                mstore(add(at, 32), lo)
            }
            if (i == ell) break;
            (hi, lo) = sha512(abi.encodePacked(b0Hi ^ hi, b0Lo ^ lo, uint8(i + 1), dstPrime));
        }
        assembly ("memory-safe") {
            mstore(uniform, length)
        }
    }

    /// @dev OS2IP of the 48 bytes at `offset`, modulo p. The integer is hi·2^256 + lo with hi < 2^128.
    function reduce(bytes memory uniform, uint256 offset, uint256 p) private pure returns (uint256) {
        uint256 hi;
        uint256 lo;
        assembly ("memory-safe") {
            let at := add(add(uniform, 32), offset)
            hi := shr(128, mload(at))
            lo := mload(add(at, 16))
        }
        // 2^256 mod p, as (2^256 - 1) mod p + 1 reduced once more.
        uint256 wrap = addmod(type(uint256).max % p, 1, p);
        return addmod(mulmod(hi, wrap, p), lo % p, p);
    }

    /// @notice FIPS 180-4 SHA-512. Returns the 64-byte digest as two big-endian words.
    function sha512(bytes memory data) internal pure returns (bytes32 hi, bytes32 lo) {
        uint256 length = data.length;
        // One 0x80 byte and a 16-byte bit length, padded to a multiple of 128 bytes.
        uint256 padded = (length + 17 + 127) / 128 * 128;
        bytes memory message = bytes.concat(data, hex"80", new bytes(padded - length - 9), bytes8(uint64(length * 8)));
        uint64[8] memory state = [
            0x6a09e667f3bcc908,
            0xbb67ae8584caa73b,
            0x3c6ef372fe94f82b,
            0xa54ff53a5f1d36f1,
            0x510e527fade682d1,
            0x9b05688c2b3e6c1f,
            0x1f83d9abfb41bd6b,
            0x5be0cd19137e2179
        ];
        uint64[80] memory w;
        for (uint256 offset; offset < padded; offset += 128) {
            compress(state, w, message, offset);
        }
        hi = bytes32(uint256(state[0]) << 192 | uint256(state[1]) << 128 | uint256(state[2]) << 64 | uint256(state[3]));
        lo = bytes32(uint256(state[4]) << 192 | uint256(state[5]) << 128 | uint256(state[6]) << 64 | uint256(state[7]));
    }

    function compress(uint64[8] memory state, uint64[80] memory w, bytes memory message, uint256 offset) private pure {
        bytes memory k = K512;
        unchecked {
            for (uint256 t; t < 16; ++t) {
                uint64 word;
                assembly ("memory-safe") {
                    word := shr(192, mload(add(add(message, 32), add(offset, mul(t, 8)))))
                }
                w[t] = word;
            }
            for (uint256 t = 16; t < 80; ++t) {
                uint64 w15 = w[t - 15];
                uint64 w2 = w[t - 2];
                uint64 s0 = rotr(w15, 1) ^ rotr(w15, 8) ^ (w15 >> 7);
                uint64 s1 = rotr(w2, 19) ^ rotr(w2, 61) ^ (w2 >> 6);
                w[t] = w[t - 16] + s0 + w[t - 7] + s1;
            }
            uint64 a = state[0];
            uint64 b = state[1];
            uint64 c = state[2];
            uint64 d = state[3];
            uint64 e = state[4];
            uint64 f = state[5];
            uint64 g = state[6];
            uint64 h = state[7];
            for (uint256 t; t < 80; ++t) {
                uint64 kt;
                assembly ("memory-safe") {
                    kt := shr(192, mload(add(add(k, 32), mul(t, 8))))
                }
                uint64 temp1 = h + (rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)) + ((e & f) ^ (~e & g)) + kt + w[t];
                uint64 temp2 = (rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)) + ((a & b) ^ (a & c) ^ (b & c));
                h = g;
                g = f;
                f = e;
                e = d + temp1;
                d = c;
                c = b;
                b = a;
                a = temp1 + temp2;
            }
            state[0] += a;
            state[1] += b;
            state[2] += c;
            state[3] += d;
            state[4] += e;
            state[5] += f;
            state[6] += g;
            state[7] += h;
        }
    }

    function rotr(uint64 x, uint64 n) private pure returns (uint64) {
        return (x >> n) | (x << (64 - n));
    }
}
