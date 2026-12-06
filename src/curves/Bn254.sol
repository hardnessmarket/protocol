// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {HashToField} from "./HashToField.sol";
import {Weierstrass} from "./Weierstrass.sol";

/// @notice BN254 G1, also called alt_bn128. y² = x³ + 3. Cofactor 1, so every curve point is in the prime-order subgroup.
/// The generator is the point (1, 2) used by the Ethereum ecAdd and ecMul precompiles.
/// RFC 9380 lists no BN254 suite. Challenges use BN254G1_XMD:SHA-256_SVDW_RO_, defined per section 8.9 the way
/// gnark-crypto does: Shallue-van de Woestijne (A = 0 rules out simplified SWU), Z = 1 from appendix H.1, h_eff = 1.
library Bn254 {
    uint256 internal constant P = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47;
    uint256 internal constant N = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
    uint256 internal constant A = 0;
    uint256 internal constant B = 3;
    uint256 internal constant GX = 1;
    uint256 internal constant GY = 2;

    /// @dev RFC 9380 section 3.1: an application tag, then the suite ID.
    bytes internal constant DST = "HARDNESSMARKET_BN254G1_XMD:SHA-256_SVDW_RO_";

    function curve() internal pure returns (Weierstrass.Curve memory) {
        return Weierstrass.Curve({
            fieldModulus: P, order: N, coefficientA: A, coefficientB: B, generatorX: GX, generatorY: GY
        });
    }

    /// @dev Z = 1, so g(Z) = 4 and 3Z² + 4A = 3.
    function svdw() internal pure returns (Weierstrass.Svdw memory) {
        return Weierstrass.Svdw({
            z: 1,
            c1: 4,
            c2: 0x183227397098d014dc2822db40c0ac2ecbc0b548b438e5469e10460b6c3e7ea3,
            c3: 0x016789af3a83522eb353c98fc6b36d713d5d8d1cc5dffffffa,
            c4: 0x10216f7ba065e00de81ac1e7808072c9dd2b2385cd7b438469602eb24829a9bd
        });
    }

    function hashToCurve(bytes memory message, bytes memory dst)
        internal
        view
        returns (uint256 x, uint256 y, bool infinity)
    {
        Weierstrass.Svdw memory svdwConstants = svdw();
        (uint256 u0, uint256 u1) = HashToField.sha256Pair(message, dst, P);
        (uint256 x0, uint256 y0) = Weierstrass.mapSvdw(P, A, B, svdwConstants, u0);
        (uint256 x1, uint256 y1) = Weierstrass.mapSvdw(P, A, B, svdwConstants, u1);
        return Weierstrass.add(P, A, x0, y0, false, x1, y1, false);
    }
}
