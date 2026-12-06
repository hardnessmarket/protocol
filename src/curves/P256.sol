// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {HashToField} from "./HashToField.sol";
import {Weierstrass} from "./Weierstrass.sol";

/// @notice NIST P-256, also known as secp256r1. a = p - 3.
/// Challenges use the RFC 9380 suite P256_XMD:SHA-256_SSWU_RO_ (section 8.2): simplified SWU with Z = -10.
library P256 {
    uint256 internal constant P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;
    uint256 internal constant N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 internal constant A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC;
    uint256 internal constant B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B;
    uint256 internal constant GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296;
    uint256 internal constant GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5;
    uint256 internal constant Z = P - 10;

    /// @dev RFC 9380 section 3.1: an application tag, then the suite ID.
    bytes internal constant DST = "HARDNESSMARKET_P256_XMD:SHA-256_SSWU_RO_";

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
        (uint256 x0, uint256 y0) = Weierstrass.mapSswu(P, A, B, Z, u0);
        (uint256 x1, uint256 y1) = Weierstrass.mapSswu(P, A, B, Z, u1);
        return Weierstrass.add(P, A, x0, y0, false, x1, y1, false);
    }
}
