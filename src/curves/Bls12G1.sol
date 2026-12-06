// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {HashToField} from "./HashToField.sol";

/// @notice BLS12-381 G1. Field elements are `hi << 256 | lo`, strictly less than p.
/// A challenge is the RFC 9380 random-oracle hash of the seed: two domain-separated field elements,
/// each passed through EIP-2537 MAP_FP_TO_G1 (the map clears the cofactor), then added. The identity is rejected.
/// Scalar verification is one G1MSM pair, the generator times the scalar.
library Bls12G1 {
    uint256 internal constant P_HI = 0x1a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant P_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;
    uint256 internal constant N = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 internal constant GX_HI = 0x17f1d3a73197d7942695638c4fa9ac0f;
    uint256 internal constant GX_LO = 0xc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb;
    uint256 internal constant GY_HI = 0x08b3f481e3aaa0f1a09e30ed741d8ae4;
    uint256 internal constant GY_LO = 0xfcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1;

    /// @dev Application DST. The `_RO_` suffix is the RFC 9380 random-oracle suite: two field elements, added after mapping.
    bytes internal constant DST = "HARDNESSMARKET_BLS12381G1_XMD:SHA-256_SSWU_RO_";

    address private constant G1_ADD = address(0x0b);
    address private constant G1_MSM = address(0x0c);
    address private constant MAP_FP_TO_G1 = address(0x10);

    function onCurve(uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo) internal view returns (bool) {
        if (isIdentity(xHi, xLo, yHi, yLo)) return false;
        (bool ok, uint256 resultXHi, uint256 resultXLo, uint256 resultYHi, uint256 resultYLo) =
            multiply(xHi, xLo, yHi, yLo, 1);
        return ok && resultXHi == xHi && resultXLo == xLo && resultYHi == yHi && resultYLo == yLo;
    }

    function hashToCurve(bytes memory message, bytes memory dst)
        internal
        view
        returns (uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo)
    {
        (uint256 u0Hi, uint256 u0Lo, uint256 u1Hi, uint256 u1Lo) = hashToField(message, dst);
        (uint256 x0Hi, uint256 x0Lo, uint256 y0Hi, uint256 y0Lo) = mapToG1(u0Hi, u0Lo);
        (uint256 x1Hi, uint256 x1Lo, uint256 y1Hi, uint256 y1Lo) = mapToG1(u1Hi, u1Lo);
        return add(x0Hi, x0Lo, y0Hi, y0Lo, x1Hi, x1Lo, y1Hi, y1Lo);
    }

    /// @dev Scalar in [1, N). G1MSM accepts a larger scalar and reduces it, so the bound is checked here.
    function matches(uint256 scalar, uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo) internal view returns (bool) {
        if (scalar == 0 || scalar >= N) return false;
        (bool ok, uint256 resultXHi, uint256 resultXLo, uint256 resultYHi, uint256 resultYLo) =
            multiply(GX_HI, GX_LO, GY_HI, GY_LO, scalar);
        return ok && resultXHi == xHi && resultXLo == xLo && resultYHi == yHi && resultYLo == yLo;
    }

    /// @dev N·Q is the identity exactly when the precompile accepts Q, which means Q is in the prime-order subgroup.
    function inSubgroup(uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo) internal view returns (bool) {
        // EIP-2537 encodes only 128 bits of each high limb. Never test a truncated point.
        if (xHi > type(uint128).max || yHi > type(uint128).max) return false;
        (bool ok, uint256 resultXHi, uint256 resultXLo, uint256 resultYHi, uint256 resultYLo) =
            multiply(xHi, xLo, yHi, yLo, N);
        return ok && isIdentity(resultXHi, resultXLo, resultYHi, resultYLo);
    }

    function isIdentity(uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo) internal pure returns (bool) {
        return xHi == 0 && xLo == 0 && yHi == 0 && yLo == 0;
    }

    function negGenerator() internal pure returns (uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo) {
        unchecked {
            yLo = P_LO - GY_LO;
            yHi = P_HI - GY_HI - (P_LO < GY_LO ? 1 : 0);
        }
        return (GX_HI, GX_LO, yHi, yLo);
    }

    /// @dev `expand_message_xmd` with SHA-256, then two 64-byte integers reduced modulo p. L = 64 and count = 2.
    function hashToField(bytes memory message, bytes memory dst)
        internal
        view
        returns (uint256 u0Hi, uint256 u0Lo, uint256 u1Hi, uint256 u1Lo)
    {
        bytes memory uniform = HashToField.expandXmdSha256(message, dst, 128);
        (u0Hi, u0Lo) = reduceToField(Bytes.slice(uniform, 0, 64));
        (u1Hi, u1Lo) = reduceToField(Bytes.slice(uniform, 64, 128));
    }

    function mapToG1(uint256 hi, uint256 lo)
        internal
        view
        returns (uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo)
    {
        return requirePoint(MAP_FP_TO_G1, encodeFieldElement(hi, lo));
    }

    function add(
        uint256 x0Hi,
        uint256 x0Lo,
        uint256 y0Hi,
        uint256 y0Lo,
        uint256 x1Hi,
        uint256 x1Lo,
        uint256 y1Hi,
        uint256 y1Lo
    ) internal view returns (uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo) {
        return requirePoint(
            G1_ADD, bytes.concat(encodePoint(x0Hi, x0Lo, y0Hi, y0Lo), encodePoint(x1Hi, x1Lo, y1Hi, y1Lo))
        );
    }

    function reduceToField(bytes memory uniformElement) private view returns (uint256 hi, uint256 lo) {
        // Preserve OZ's MODEXP failure panic, distinct from the empty EIP-2537 call revert below.
        bytes memory remainder = Math.modExp(uniformElement, hex"01", abi.encode(P_HI, P_LO));
        return abi.decode(remainder, (uint256, uint256));
    }

    function multiply(uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo, uint256 scalar)
        private
        view
        returns (bool ok, uint256 resultXHi, uint256 resultXLo, uint256 resultYHi, uint256 resultYLo)
    {
        return tryPoint(G1_MSM, abi.encodePacked(encodePoint(xHi, xLo, yHi, yLo), scalar));
    }

    function requirePoint(address precompile, bytes memory input)
        private
        view
        returns (uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo)
    {
        bool ok;
        (ok, xHi, xLo, yHi, yLo) = tryPoint(precompile, input);
        require(ok);
    }

    /// @dev Missing precompiles can report call success with no return data. Require a full point;
    /// callers choose whether failure means false (MSM) or an empty revert (add and map).
    /// Invalid inputs may burn all gas forwarded to the precompile, as specified by EIP-2537.
    function tryPoint(address precompile, bytes memory input)
        private
        view
        returns (bool ok, uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo)
    {
        (bool success, bytes memory output) = precompile.staticcall(input);
        if (!success || output.length != 128) return (false, 0, 0, 0, 0);
        (xHi, xLo, yHi, yLo) = abi.decode(output, (uint256, uint256, uint256, uint256));
        return (true, uint128(xHi), xLo, uint128(yHi), yLo);
    }

    /// @dev EIP-2537 Fp: 16 zero bytes, then the 16-byte high limb, then the 32-byte low limb.
    /// Preserve truncation at the precompile boundary: `onCurve` checks the full limbs against the result.
    function encodeFieldElement(uint256 hi, uint256 lo) private pure returns (bytes memory) {
        return abi.encode(uint128(hi), lo);
    }

    function encodePoint(uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo) private pure returns (bytes memory) {
        return abi.encode(uint128(xHi), xLo, uint128(yHi), yLo);
    }
}
