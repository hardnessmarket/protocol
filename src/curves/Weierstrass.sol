// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

/// @notice Shared group law and RFC 9380 maps for prime-order short Weierstrass curves y² = x³ + ax + b.
/// Register only a nonsingular curve over a prime field with p ≡ 3 (mod 4), and a generator
/// of odd prime order n spanning the whole group (cofactor one, so RFC 9380 h_eff = 1).
/// Nothing here establishes primality, nonsingularity, group order, or generator order; tests pin the constants.
library Weierstrass {
    struct Curve {
        uint256 fieldModulus;
        uint256 order;
        uint256 coefficientA;
        uint256 coefficientB;
        uint256 generatorX;
        uint256 generatorY;
    }

    /// @dev Shallue-van de Woestijne constants (RFC 9380 appendix F.1). c1 = g(Z), c2 = -Z / 2,
    /// c3 = sqrt(-g(Z)·(3Z² + 4A)) with sgn0(c3) = 0, and c4 = -4·g(Z) / (3Z² + 4A).
    struct Svdw {
        uint256 z;
        uint256 c1;
        uint256 c2;
        uint256 c3;
        uint256 c4;
    }

    function onCurve(Curve memory parameters, uint256 x, uint256 y) internal pure returns (bool) {
        if (x >= parameters.fieldModulus || y >= parameters.fieldModulus) return false;
        return mulmod(y, y, parameters.fieldModulus)
            == polynomial(parameters.fieldModulus, parameters.coefficientA, parameters.coefficientB, x);
    }

    /// @dev RFC 9380 section 6.6.2, simplified SWU for y² = x³ + ax + b with a, b ≠ 0 and a non-square Z.
    function mapSswu(uint256 modulus, uint256 coefficientA, uint256 coefficientB, uint256 nonSquareZ, uint256 u)
        internal
        view
        returns (uint256 x, uint256 y)
    {
        uint256 zu2 = mulmod(nonSquareZ, mulmod(u, u, modulus), modulus);
        // 1. tv1 = inv0(Z²u⁴ + Zu²)
        uint256 tv1 = Math.invModPrime(addmod(mulmod(zu2, zu2, modulus), zu2, modulus), modulus);
        uint256 x1;
        if (tv1 == 0) {
            // 3. Exceptional case: x1 = B / (Z·A).
            x1 = mulmod(coefficientB, Math.invModPrime(mulmod(nonSquareZ, coefficientA, modulus), modulus), modulus);
        } else {
            // 2. x1 = (-B / A)·(1 + tv1)
            x1 = mulmod(
                mulmod(modulus - coefficientB, Math.invModPrime(coefficientA, modulus), modulus),
                addmod(1, tv1, modulus),
                modulus
            );
        }
        bool square;
        (square, y) = sqrt(polynomial(modulus, coefficientA, coefficientB, x1), modulus);
        if (square) {
            x = x1;
        } else {
            // 5. x2 = Z·u²·x1. Then g(x2) is square, by the choice of Z.
            x = mulmod(zu2, x1, modulus);
            (square, y) = sqrt(polynomial(modulus, coefficientA, coefficientB, x), modulus);
            assert(square);
        }
        if (u % 2 != y % 2) y = modulus - y;
    }

    /// @dev RFC 9380 section 6.6.1, Shallue-van de Woestijne, following the straight-line appendix F.1.
    function mapSvdw(uint256 modulus, uint256 coefficientA, uint256 coefficientB, Svdw memory constants, uint256 u)
        internal
        view
        returns (uint256 x, uint256 y)
    {
        uint256 tv1 = mulmod(mulmod(u, u, modulus), constants.c1, modulus);
        uint256 tv2 = addmod(1, tv1, modulus);
        tv1 = addmod(1, modulus - tv1, modulus);
        uint256 tv3 = Math.invModPrime(mulmod(tv1, tv2, modulus), modulus);
        uint256 tv4 = mulmod(mulmod(mulmod(u, tv1, modulus), tv3, modulus), constants.c3, modulus);
        bool square;
        x = addmod(constants.c2, modulus - tv4, modulus);
        (square, y) = sqrt(polynomial(modulus, coefficientA, coefficientB, x), modulus);
        if (!square) {
            x = addmod(constants.c2, tv4, modulus);
            (square, y) = sqrt(polynomial(modulus, coefficientA, coefficientB, x), modulus);
        }
        if (!square) {
            // x3 = Z + c4·(tv2²·tv3)². One of the three candidates is always square.
            uint256 scaled = mulmod(mulmod(tv2, tv2, modulus), tv3, modulus);
            x = addmod(constants.z, mulmod(constants.c4, mulmod(scaled, scaled, modulus), modulus), modulus);
            (square, y) = sqrt(polynomial(modulus, coefficientA, coefficientB, x), modulus);
            assert(square);
        }
        if (u % 2 != y % 2) y = modulus - y;
    }

    /// @dev Affine addition, including doubling. `infinity` marks the identity, which has no affine coordinates.
    function add(
        uint256 modulus,
        uint256 coefficientA,
        uint256 x1,
        uint256 y1,
        bool infinity1,
        uint256 x2,
        uint256 y2,
        bool infinity2
    ) internal view returns (uint256 x3, uint256 y3, bool infinity3) {
        if (infinity1) return (x2, y2, infinity2);
        if (infinity2) return (x1, y1, false);
        uint256 slope;
        if (x1 == x2) {
            if (addmod(y1, y2, modulus) == 0) return (0, 0, true);
            // Tangent slope: (3x² + a) / 2y.
            slope = fieldQuotient(
                addmod(mulmod(3, mulmod(x1, x1, modulus), modulus), coefficientA, modulus),
                addmod(y1, y1, modulus),
                modulus
            );
        } else {
            slope = fieldQuotient(addmod(y2, modulus - y1, modulus), addmod(x2, modulus - x1, modulus), modulus);
        }
        (x3, y3) = pointFromSlope(modulus, x1, y1, x2, slope);
    }

    /// @dev Public scalar only. Affine double-and-add; field inversions via MODEXP.
    /// The running prefix stays below n and n is odd, so the accumulator never hits infinity
    /// and G is never added to ±itself.
    function matches(Curve memory parameters, uint256 scalar, uint256 expectedX, uint256 expectedY)
        internal
        view
        returns (bool)
    {
        if (scalar == 0 || scalar >= parameters.order) return false;
        uint256 modulus = parameters.fieldModulus;
        uint256 coefficientA = parameters.coefficientA;
        uint256 generatorX = parameters.generatorX;
        uint256 generatorY = parameters.generatorY;
        uint256 x = generatorX;
        uint256 y = generatorY;
        for (uint256 bit = Math.log2(scalar); bit > 0; --bit) {
            // Tangent slope: (3x² + a) / 2y.
            uint256 slope = fieldQuotient(
                addmod(mulmod(3, mulmod(x, x, modulus), modulus), coefficientA, modulus), addmod(y, y, modulus), modulus
            );
            (x, y) = pointFromSlope(modulus, x, y, x, slope);
            if (((scalar >> (bit - 1)) & 1) != 0) {
                // Secant slope: (generatorY - y) / (generatorX - x).
                slope = fieldQuotient(
                    addmod(generatorY, modulus - y, modulus), addmod(generatorX, modulus - x, modulus), modulus
                );
                (x, y) = pointFromSlope(modulus, x, y, generatorX, slope);
            }
        }
        return x == expectedX && y == expectedY;
    }

    /// @dev Square root for p ≡ 3 (mod 4): r = v^((p + 1) / 4), and v is square exactly when r² = v.
    function sqrt(uint256 value, uint256 modulus) internal view returns (bool square, uint256 root) {
        // p ≡ 3 (mod 4) ⇒ (p + 1) / 4 = p / 4 + 1, and the add cannot overflow.
        root = Math.modExp(value, modulus / 4 + 1, modulus);
        square = mulmod(root, root, modulus) == value;
    }

    function fieldQuotient(uint256 numerator, uint256 denominator, uint256 modulus) internal view returns (uint256) {
        return mulmod(numerator, Math.invModPrime(denominator, modulus), modulus);
    }

    function polynomial(uint256 modulus, uint256 coefficientA, uint256 coefficientB, uint256 x)
        private
        pure
        returns (uint256)
    {
        return addmod(
            addmod(mulmod(mulmod(x, x, modulus), x, modulus), mulmod(coefficientA, x, modulus), modulus),
            coefficientB,
            modulus
        );
    }

    function pointFromSlope(uint256 modulus, uint256 x, uint256 y, uint256 otherX, uint256 slope)
        private
        pure
        returns (uint256 nextX, uint256 nextY)
    {
        nextX = addmod(mulmod(slope, slope, modulus), modulus - addmod(x, otherX, modulus), modulus);
        nextY = addmod(mulmod(slope, addmod(x, modulus - nextX, modulus), modulus), modulus - y, modulus);
    }
}
