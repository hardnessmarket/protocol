// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {HashToField} from "./HashToField.sol";
import {Weierstrass} from "./Weierstrass.sol";

/// @notice secp256k1, y² = x³ + 7.
/// Challenges use the RFC 9380 suite secp256k1_XMD:SHA-256_SSWU_RO_ (section 8.7): simplified SWU onto the
/// 3-isogenous curve E' (A' ≠ 0), addition on E', then the 3-isogeny of appendix E.1 back to secp256k1.
library Secp256k1 {
    uint256 internal constant P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
    uint256 internal constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 internal constant A = 0;
    uint256 internal constant B = 7;
    uint256 internal constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
    uint256 internal constant GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8;

    /// @dev Isogenous curve E': y² = x³ + A'x + B', and Z = -11.
    uint256 internal constant ISO_A = 0x3f8731abdd661adca08a5558f0f5d272e953d363cb6f0e5d405447c01a444533;
    uint256 internal constant ISO_B = 1771;
    uint256 internal constant Z = P - 11;

    /// @dev RFC 9380 section 3.1: an application tag, then the suite ID.
    bytes internal constant DST = "HARDNESSMARKET_secp256k1_XMD:SHA-256_SSWU_RO_";

    function curve() internal pure returns (Weierstrass.Curve memory) {
        return Weierstrass.Curve({
            fieldModulus: P, order: N, coefficientA: A, coefficientB: B, generatorX: GX, generatorY: GY
        });
    }

    function hashToCurve(bytes memory message, bytes memory dst)
        internal
        view
        returns (uint256 x, uint256 y, bool infinity)
    {
        (uint256 u0, uint256 u1) = HashToField.sha256Pair(message, dst, P);
        (uint256 x0, uint256 y0) = Weierstrass.mapSswu(P, ISO_A, ISO_B, Z, u0);
        (uint256 x1, uint256 y1) = Weierstrass.mapSswu(P, ISO_A, ISO_B, Z, u1);
        // iso_map is a homomorphism, so add on E' and map once (RFC 9380 section 6.6.3).
        (x, y, infinity) = Weierstrass.add(P, ISO_A, x0, y0, false, x1, y1, false);
        if (!infinity) (x, y, infinity) = isoMap(x, y);
    }

    /// @dev RFC 9380 appendix E.1. A zero denominator maps to the identity.
    function isoMap(uint256 x, uint256 y) internal view returns (uint256, uint256, bool) {
        uint256 xSquared = mulmod(x, x, P);
        uint256 xCubed = mulmod(xSquared, x, P);
        uint256 xNum = cubic(
            x,
            xSquared,
            xCubed,
            0x8e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38daaaaa88c,
            0x534c328d23f234e6e2a413deca25caece4506144037c40314ecbd0b53d9dd262,
            0x07d3d4c80bc321d5b9f315cea7fd44c5d595d2fc0bf63b92dfff1044f17c6581,
            0x8e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38daaaaa8c7
        );
        uint256 xDen = cubic(
            x,
            xSquared,
            xCubed,
            0,
            1,
            0xedadc6f64383dc1df7c4b2d51b54225406d36b641f5e41bbc52a56612a8c6d14,
            0xd35771193d94918a9ca34ccbb7b640dd86cd409542f8487d9fe6b745781eb49b
        );
        uint256 yNum = cubic(
            x,
            xSquared,
            xCubed,
            0x2f684bda12f684bda12f684bda12f684bda12f684bda12f684bda12f38e38d84,
            0x29a6194691f91a73715209ef6512e576722830a201be2018a765e85a9ecee931,
            0xc75e0c32d5cb7c0fa9d0a54b12a0a6d5647ab046d686da6fdffc90fc201d71a3,
            0x4bda12f684bda12f684bda12f684bda12f684bda12f684bda12f684b8e38e23c
        );
        uint256 yDen = cubic(
            x,
            xSquared,
            xCubed,
            1,
            0x6484aa716545ca2cf3a70c3fa8fe337e0a3d21162f0d6299a7bf8192bfd2a76f,
            0x7a06534bb8bdb49fd5e9e6632722c2989467c1bfc8e8d978dfb425d2685c2573,
            0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffff93b
        );
        if (xDen == 0 || yDen == 0) return (0, 0, true);
        return (Weierstrass.fieldQuotient(xNum, xDen, P), mulmod(y, Weierstrass.fieldQuotient(yNum, yDen, P), P), false);
    }

    function cubic(
        uint256 x,
        uint256 xSquared,
        uint256 xCubed,
        uint256 cubicCoefficient,
        uint256 squareCoefficient,
        uint256 linearCoefficient,
        uint256 constantTerm
    ) private pure returns (uint256) {
        return addmod(
            addmod(mulmod(cubicCoefficient, xCubed, P), mulmod(squareCoefficient, xSquared, P), P),
            addmod(mulmod(linearCoefficient, x, P), constantTerm, P),
            P
        );
    }
}
