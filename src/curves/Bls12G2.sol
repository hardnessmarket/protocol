// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {Bls12G1} from "./Bls12G1.sol";
import {HashToField} from "./HashToField.sol";

/// @notice BLS12-381 G2, over Fp2 = Fp[i] / (i² + 1). An Fp2 element is c0 + c1·i, and each Fp component is
/// `hi << 256 | lo` with hi < 2^128. A point is (x0, x1, y0, y1), with x = x0 + x1·i and y = y0 + y1·i.
/// A challenge is the RFC 9380 hash_to_curve output of the suite BLS12381G2_XMD:SHA-256_SSWU_RO_ (section 8.8.2):
/// two Fp2 elements, each passed through EIP-2537 MAP_FP2_TO_G2 (SSWU, 3-isogeny, cofactor clearing), then added.
/// Scalar verification is one G2MSM pair, the generator times the scalar.
library Bls12G2 {
    uint256 internal constant N = Bls12G1.N;

    /// @dev Generator, from the BLS12-381 specification (also the IETF BLS signature draft).
    uint256 internal constant GX0_HI = 0x024aa2b2f08f0a91260805272dc51051;
    uint256 internal constant GX0_LO = 0xc6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8;
    uint256 internal constant GX1_HI = 0x13e02b6052719f607dacd3a088274f65;
    uint256 internal constant GX1_LO = 0x596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e;
    uint256 internal constant GY0_HI = 0x0ce5d527727d6e118cc9cdc6da2e351a;
    uint256 internal constant GY0_LO = 0xadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801;
    uint256 internal constant GY1_HI = 0x0606c4a02ea734cc32acd2b02bc28b99;
    uint256 internal constant GY1_LO = 0xcb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be;

    /// @dev RFC 9380 section 3.1: an application tag, then the suite ID.
    bytes internal constant DST = "HARDNESSMARKET_BLS12381G2_XMD:SHA-256_SSWU_RO_";

    address private constant G2_ADD = address(0x0d);
    address private constant G2_MSM = address(0x0e);
    address private constant MAP_FP2_TO_G2 = address(0x11);

    /// @dev Eight words: x0Hi, x0Lo, x1Hi, x1Lo, y0Hi, y0Lo, y1Hi, y1Lo. All zero is the identity.
    struct Point {
        uint256[8] words;
    }

    function generator() internal pure returns (Point memory point) {
        point.words = [GX0_HI, GX0_LO, GX1_HI, GX1_LO, GY0_HI, GY0_LO, GY1_HI, GY1_LO];
    }

    /// @dev -G: negate both components of y.
    function negGenerator() internal pure returns (Point memory point) {
        point = generator();
        (point.words[4], point.words[5]) = negate(GY0_HI, GY0_LO);
        (point.words[6], point.words[7]) = negate(GY1_HI, GY1_LO);
    }

    /// @dev Precompiles accept only canonical points on the curve and in the subgroup, so 1·Q = Q exactly then.
    function onCurve(Point memory candidate) internal view returns (bool) {
        if (isIdentity(candidate)) return false;
        (bool ok, Point memory product) = multiply(candidate, 1);
        return ok && equal(candidate, product);
    }

    /// @dev Scalar in [1, N). G2MSM accepts a larger scalar and reduces it, so the bound is checked here.
    function matches(uint256 scalar, Point memory expected) internal view returns (bool) {
        if (scalar == 0 || scalar >= N) return false;
        (bool ok, Point memory product) = multiply(generator(), scalar);
        return ok && equal(product, expected);
    }

    /// @dev N·Q is the identity exactly when the precompile accepts Q, which means Q is in the prime-order subgroup.
    function inSubgroup(Point memory candidate) internal view returns (bool) {
        (bool ok, Point memory product) = multiply(candidate, N);
        return ok && isIdentity(product);
    }

    /// @dev RFC 9380 hash_to_curve: hash_to_field(msg, 2) over Fp2 (L = 64, m = 2), map each element, add.
    function hashToCurve(bytes memory message, bytes memory dst) internal view returns (Point memory) {
        bytes memory uniform = HashToField.expandXmdSha256(message, dst, 256);
        bytes memory u0 = bytes.concat(reduce(uniform, 0), reduce(uniform, 64));
        bytes memory u1 = bytes.concat(reduce(uniform, 128), reduce(uniform, 192));
        bytes memory mapped0 = call(MAP_FP2_TO_G2, u0);
        bytes memory mapped1 = call(MAP_FP2_TO_G2, u1);
        return decode(call(G2_ADD, bytes.concat(mapped0, mapped1)));
    }

    function isIdentity(Point memory point) internal pure returns (bool) {
        for (uint256 word; word < 8; ++word) {
            if (point.words[word] != 0) return false;
        }
        return true;
    }

    function equal(Point memory left, Point memory right) private pure returns (bool) {
        for (uint256 word; word < 8; ++word) {
            if (left.words[word] != right.words[word]) return false;
        }
        return true;
    }

    /// @dev 64 uniform bytes as an integer modulo p, returned in the EIP-2537 64-byte Fp encoding.
    function reduce(bytes memory uniform, uint256 offset) private view returns (bytes memory) {
        bytes memory element = new bytes(64);
        assembly ("memory-safe") {
            let from := add(add(uniform, 32), offset)
            mstore(add(element, 32), mload(from))
            mstore(add(element, 64), mload(add(from, 32)))
        }
        return Math.modExp(element, hex"01", abi.encode(Bls12G1.P_HI, Bls12G1.P_LO));
    }

    /// @dev p - (hi << 256 | lo), for a nonzero canonical field element.
    function negate(uint256 hi, uint256 lo) private pure returns (uint256 negatedHi, uint256 negatedLo) {
        unchecked {
            return (Bls12G1.P_HI - hi - (Bls12G1.P_LO < lo ? 1 : 0), Bls12G1.P_LO - lo);
        }
    }

    function multiply(Point memory base, uint256 scalar) private view returns (bool ok, Point memory product) {
        // EIP-2537 encodes only 128 bits of each high limb. Never test a truncated point.
        for (uint256 highLimb; highLimb < 8; highLimb += 2) {
            if (base.words[highLimb] > type(uint128).max) return (false, product);
        }
        (bool success, bytes memory output) = G2_MSM.staticcall(abi.encodePacked(encode(base), scalar));
        if (!success || output.length != 256) return (false, product);
        return (true, decode(output));
    }

    /// @dev Missing precompiles can report success with no return data, so require a full point.
    /// Invalid inputs may burn all gas forwarded to the precompile, as specified by EIP-2537.
    function call(address precompile, bytes memory input) private view returns (bytes memory output) {
        bool success;
        (success, output) = precompile.staticcall(input);
        require(success && output.length == 256);
    }

    function encode(Point memory point) private pure returns (bytes memory) {
        return abi.encode(point.words);
    }

    function decode(bytes memory output) private pure returns (Point memory point) {
        point.words = abi.decode(output, (uint256[8]));
    }
}
