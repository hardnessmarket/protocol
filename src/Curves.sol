// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Bls12G1} from "./curves/Bls12G1.sol";
import {Bls12G2} from "./curves/Bls12G2.sol";
import {Bn254} from "./curves/Bn254.sol";
import {Edwards25519} from "./curves/Edwards25519.sol";
import {P256} from "./curves/P256.sol";
import {Secp256k1} from "./curves/Secp256k1.sol";
import {Weierstrass} from "./curves/Weierstrass.sol";

/// @notice Curve plug-in. `Id` selects the group. Every challenge is an RFC 9380 hash_to_curve output.
/// Each group fixes its hash-to-curve suite and generator. `derive` uses the market DST;
/// `hashToCurve` also accepts external transcripts using the same suite.
library Curves {
    struct Point {
        uint256 xHi;
        uint256 xLo;
        uint256 yHi;
        uint256 yLo;
        /// @dev Imaginary Fp2 components, BLS12-381 G2 only: x = (xHi, xLo) + (xImHi, xImLo)·i, likewise y.
        uint256 xImHi;
        uint256 xImLo;
        uint256 yImHi;
        uint256 yImLo;
    }

    enum Id {
        Secp256k1,
        P256,
        Bls12G1,
        Bn254,
        Edwards25519,
        Bls12G2
    }

    error UnknownCurve();

    /// @dev Short Weierstrass curves whose coordinates fit in uint256.
    function curve(Id curveId) internal pure returns (Weierstrass.Curve memory) {
        if (curveId == Id.Secp256k1) return Secp256k1.curve();
        if (curveId == Id.P256) return P256.curve();
        if (curveId == Id.Bn254) return Bn254.curve();
        revert UnknownCurve();
    }

    /// @dev RFC 9380 hash_to_curve (random-oracle suite) of `seed || I2OSP(counter, 32)` under the curve's DST.
    /// The counter starts at zero and advances only if the output is the identity, which has negligible probability.
    function derive(Id curveId, bytes32 seed) internal view returns (Point memory challenge) {
        bytes memory dst = marketDST(curveId);
        for (uint256 counter = 0;; ++counter) {
            bool identity;
            (challenge, identity) = hashToCurve(curveId, abi.encodePacked(seed, counter), dst);
            if (!identity) return challenge;
        }
    }

    function marketDST(Id curveId) internal pure returns (bytes memory) {
        if (curveId == Id.Secp256k1) return Secp256k1.DST;
        if (curveId == Id.P256) return P256.DST;
        if (curveId == Id.Bls12G1) return Bls12G1.DST;
        if (curveId == Id.Bn254) return Bn254.DST;
        if (curveId == Id.Edwards25519) return Edwards25519.DST;
        if (curveId == Id.Bls12G2) return Bls12G2.DST;
        revert UnknownCurve();
    }

    /// @dev Hash the exact transcript bytes with the group's fixed suite. No prefix, counter or retry.
    function hashToCurve(Id curveId, bytes memory message, bytes memory dst)
        internal
        view
        returns (Point memory result, bool identity)
    {
        if (curveId == Id.Secp256k1) {
            (result.xLo, result.yLo, identity) = Secp256k1.hashToCurve(message, dst);
        } else if (curveId == Id.P256) {
            (result.xLo, result.yLo, identity) = P256.hashToCurve(message, dst);
        } else if (curveId == Id.Bls12G1) {
            (result.xHi, result.xLo, result.yHi, result.yLo) = Bls12G1.hashToCurve(message, dst);
            identity = Bls12G1.isIdentity(result.xHi, result.xLo, result.yHi, result.yLo);
        } else if (curveId == Id.Bn254) {
            (result.xLo, result.yLo, identity) = Bn254.hashToCurve(message, dst);
        } else if (curveId == Id.Edwards25519) {
            (result.xLo, result.yLo) = Edwards25519.hashToCurve(message, dst);
            identity = Edwards25519.isIdentity(result.xLo, result.yLo);
        } else if (curveId == Id.Bls12G2) {
            Bls12G2.Point memory g2Point = Bls12G2.hashToCurve(message, dst);
            return (fromG2(g2Point), Bls12G2.isIdentity(g2Point));
        } else {
            revert UnknownCurve();
        }
    }

    function matches(Id curveId, uint256 scalar, Point memory expected) internal view returns (bool) {
        if (curveId == Id.Bls12G2) return Bls12G2.matches(scalar, toG2(expected));
        if (!fitsSingleField(expected)) return false;
        if (curveId == Id.Bls12G1) {
            return Bls12G1.matches(scalar, expected.xHi, expected.xLo, expected.yHi, expected.yLo);
        }
        if (!fitsNarrowCurve(expected)) return false;
        if (curveId == Id.Edwards25519) return Edwards25519.matches(scalar, expected.xLo, expected.yLo);
        return Weierstrass.matches(curve(curveId), scalar, expected.xLo, expected.yLo);
    }

    function onCurve(Id curveId, Point memory candidate) internal view returns (bool) {
        if (curveId == Id.Bls12G2) return Bls12G2.onCurve(toG2(candidate));
        if (!fitsSingleField(candidate)) return false;
        if (curveId == Id.Bls12G1) return Bls12G1.onCurve(candidate.xHi, candidate.xLo, candidate.yHi, candidate.yLo);
        if (!fitsNarrowCurve(candidate)) return false;
        if (curveId == Id.Edwards25519) return Edwards25519.onCurve(candidate.xLo, candidate.yLo);
        return Weierstrass.onCurve(curve(curveId), candidate.xLo, candidate.yLo);
    }

    function fitsSingleField(Point memory candidate) private pure returns (bool) {
        return candidate.xImHi == 0 && candidate.xImLo == 0 && candidate.yImHi == 0 && candidate.yImLo == 0;
    }

    /// @dev A point over Fp, or the real parts of a G2 point. Imaginary components are zero.
    function point(uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo) internal pure returns (Point memory result) {
        (result.xHi, result.xLo, result.yHi, result.yLo) = (xHi, xLo, yHi, yLo);
    }

    function fromG2(Bls12G2.Point memory g2Point) internal pure returns (Point memory) {
        uint256[8] memory words = g2Point.words;
        return Point(words[0], words[1], words[4], words[5], words[2], words[3], words[6], words[7]);
    }

    function toG2(Point memory wide) internal pure returns (Bls12G2.Point memory g2Point) {
        g2Point.words = [wide.xHi, wide.xLo, wide.xImHi, wide.xImLo, wide.yHi, wide.yLo, wide.yImHi, wide.yImLo];
    }

    function fitsNarrowCurve(Point memory candidate) private pure returns (bool) {
        return candidate.xHi == 0 && candidate.yHi == 0;
    }

    function generator(Id curveId) internal pure returns (Point memory) {
        if (curveId == Id.Bls12G2) return fromG2(Bls12G2.generator());
        if (curveId == Id.Bls12G1) return point(Bls12G1.GX_HI, Bls12G1.GX_LO, Bls12G1.GY_HI, Bls12G1.GY_LO);
        if (curveId == Id.Edwards25519) return point(0, Edwards25519.BX, 0, Edwards25519.BY);
        Weierstrass.Curve memory parameters = curve(curveId);
        return point(0, parameters.generatorX, 0, parameters.generatorY);
    }

    function negGenerator(Id curveId) internal pure returns (Point memory) {
        if (curveId == Id.Bls12G2) return fromG2(Bls12G2.negGenerator());
        if (curveId == Id.Bls12G1) {
            (uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo) = Bls12G1.negGenerator();
            return point(xHi, xLo, yHi, yLo);
        }
        if (curveId == Id.Edwards25519) {
            (uint256 x, uint256 y) = Edwards25519.negGenerator();
            return point(0, x, 0, y);
        }
        Weierstrass.Curve memory parameters = curve(curveId);
        return point(0, parameters.generatorX, 0, parameters.fieldModulus - parameters.generatorY);
    }

    function order(Id curveId) internal pure returns (uint256) {
        if (curveId == Id.Bls12G1 || curveId == Id.Bls12G2) return Bls12G1.N;
        if (curveId == Id.Edwards25519) return Edwards25519.N;
        return curve(curveId).order;
    }
}
