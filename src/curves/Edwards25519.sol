// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {HashToField} from "./HashToField.sol";

/// @notice edwards25519. -x² + y² = 1 + d x² y², with d = -121665/121666, over p = 2^255 - 19.
/// p ≡ 5 (mod 8), so a square root is a^((p + 3) / 8), times √(-1) when that square is -a.
/// Challenges use the RFC 9380 suite edwards25519_XMD:SHA-512_ELL2_RO_ (section 8.5). The cofactor clearing
/// (h_eff = 8) puts every challenge in the prime-order subgroup.
library Edwards25519 {
    uint256 internal constant P = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed;
    uint256 internal constant N = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed;
    uint256 internal constant D = 0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3;
    /// @dev 2^((p - 1) / 4) mod p, a square root of -1.
    uint256 internal constant SQRT_M1 = 0x2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0;
    uint256 internal constant BX = 0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a;
    uint256 internal constant BY = 0x6666666666666666666666666666666666666666666666666666666666666658;
    /// @dev curve25519 coefficient J (RFC 7748 A = 486662).
    uint256 internal constant MONTGOMERY_J = 486662;
    /// @dev √-486664 with sgn0 = 0, so the map sends the curve25519 base point to the edwards25519 base point.
    uint256 internal constant MAP_C1 = 0x0f26edf460a006bbd27b08dc03fc4f7ec5a1d3d14b7d1a82cc6e04aaff457e06;

    /// @dev RFC 9380 section 3.1: an application tag, then the suite ID.
    bytes internal constant DST = "HARDNESSMARKET_edwards25519_XMD:SHA-512_ELL2_RO_";

    function onCurve(uint256 x, uint256 y) internal pure returns (bool) {
        if (x >= P || y >= P) return false;
        uint256 xSquared = mulmod(x, x, P);
        uint256 ySquared = mulmod(y, y, P);
        return addmod(ySquared, P - xSquared, P) == addmod(1, mulmod(mulmod(D, xSquared, P), ySquared, P), P);
    }

    /// @dev RFC 9380 section 8.5, hash_to_curve: two field elements, Elligator 2 on each, add, then clear the cofactor.
    function hashToCurve(bytes memory message, bytes memory dst) internal view returns (uint256 x, uint256 y) {
        (uint256 u0, uint256 u1) = HashToField.sha512Pair(message, dst, P);
        (uint256 x0, uint256 y0) = mapToCurve(u0);
        (uint256 x1, uint256 y1) = mapToCurve(u1);
        (x, y) = add(x0, y0, x1, y1);
        // h_eff = 8: three doublings.
        for (uint256 doubling; doubling < 3; ++doubling) {
            (x, y) = add(x, y, x, y);
        }
    }

    /// @dev RFC 9380 section 6.8.2: Elligator 2 to curve25519 (section 6.7.1, J = 486662, K = 1, Z = 2),
    /// then the RFC 7748 birational map (x, y) = (√-486664 · s / t, (s - 1) / (s + 1)).
    function mapToCurve(uint256 u) internal view returns (uint256 x, uint256 y) {
        // x1 = -J / (1 + 2u²). 2 is a non-square and -1 is a square mod p, so the denominator is never zero.
        uint256 montgomeryU =
            mulmod(P - MONTGOMERY_J, Math.invModPrime(addmod(1, mulmod(2, mulmod(u, u, P), P), P), P), P);
        (bool square, uint256 montgomeryV) = sqrt(montgomeryPolynomial(montgomeryU));
        if (square) {
            // sgn0(t) = 1 for x1.
            if (montgomeryV % 2 == 0) montgomeryV = P - montgomeryV;
        } else {
            // x2 = -x1 - J, and g(x2) = 2u²·g(x1) is square. sgn0(t) = 0 for x2.
            montgomeryU = addmod(P - montgomeryU, P - MONTGOMERY_J, P);
            (square, montgomeryV) = sqrt(montgomeryPolynomial(montgomeryU));
            assert(square);
            if (montgomeryV % 2 == 1) montgomeryV = P - montgomeryV;
        }
        // Exceptional case t·(s + 1) = 0 maps to the identity.
        uint256 montgomeryUPlusOne = addmod(montgomeryU, 1, P);
        uint256 inverse = Math.invModPrime(mulmod(montgomeryV, montgomeryUPlusOne, P), P);
        if (inverse == 0) return (0, 1);
        x = mulmod(mulmod(MAP_C1, montgomeryU, P), mulmod(montgomeryUPlusOne, inverse, P), P);
        y = mulmod(addmod(montgomeryU, P - 1, P), mulmod(montgomeryV, inverse, P), P);
    }

    function isIdentity(uint256 x, uint256 y) internal pure returns (bool) {
        return x == 0 && y == 1;
    }

    function montgomeryPolynomial(uint256 montgomeryU) private pure returns (uint256) {
        // u³ + J u² + u
        return mulmod(addmod(mulmod(addmod(montgomeryU, MONTGOMERY_J, P), montgomeryU, P), 1, P), montgomeryU, P);
    }

    /// @dev Scalar in [1, N). N is an odd prime and the addition law is complete, so scalar·B stays off the identity.
    function matches(uint256 scalar, uint256 expectedX, uint256 expectedY) internal view returns (bool) {
        if (scalar == 0 || scalar >= N) return false;
        (uint256 x, uint256 y) = multiply(scalar, BX, BY);
        return x == expectedX && y == expectedY;
    }

    /// @dev N·Q is the identity exactly for the prime-order subgroup.
    function inSubgroup(uint256 x, uint256 y) internal view returns (bool) {
        if (!onCurve(x, y)) return false;
        (x, y) = multiply(N, x, y);
        return isIdentity(x, y);
    }

    function negGenerator() internal pure returns (uint256 x, uint256 y) {
        return (P - BX, BY);
    }

    /// @dev Left-to-right double-and-add from the leading bit. N·Q returns the identity (0, 1).
    function multiply(uint256 scalar, uint256 baseX, uint256 baseY) private view returns (uint256 x, uint256 y) {
        x = baseX;
        y = baseY;
        for (uint256 bit = Math.log2(scalar); bit > 0; --bit) {
            (x, y) = add(x, y, x, y);
            if (((scalar >> (bit - 1)) & 1) == 1) (x, y) = add(x, y, baseX, baseY);
        }
    }

    /// @dev Complete addition on a = -1. Both denominators are nonzero for every pair of curve points.
    function add(uint256 x1, uint256 y1, uint256 x2, uint256 y2) private view returns (uint256 x3, uint256 y3) {
        uint256 x1x2 = mulmod(x1, x2, P);
        uint256 y1y2 = mulmod(y1, y2, P);
        uint256 curveTerm = mulmod(mulmod(D, x1x2, P), y1y2, P);
        uint256 denominatorX = addmod(1, curveTerm, P);
        uint256 denominatorY = addmod(1, P - curveTerm, P);
        // Invert the product once; multiplying by the other denominator isolates each inverse.
        uint256 inverseProduct = Math.invModPrime(mulmod(denominatorX, denominatorY, P), P);
        x3 = mulmod(addmod(mulmod(x1, y2, P), mulmod(y1, x2, P), P), mulmod(denominatorY, inverseProduct, P), P);
        y3 = mulmod(addmod(y1y2, x1x2, P), mulmod(denominatorX, inverseProduct, P), P);
    }

    function sqrt(uint256 radicand) private view returns (bool hasRoot, uint256 root) {
        if (radicand == 0) return (true, 0);
        root = Math.modExp(radicand, (P + 3) / 8, P);
        if (mulmod(root, root, P) == radicand) return (true, root);
        root = mulmod(root, SQRT_M1, P);
        if (mulmod(root, root, P) == radicand) return (true, root);
        return (false, 0);
    }
}
