// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {Curves} from "../src/Curves.sol";

/// @dev Independent expected coordinates from test/generate_challenge_vectors.py.
/// Seeds are 32-byte big-endian integers. Each challenge is RFC 9380 hash_to_curve of seed || I2OSP(0, 32)
/// under the application DST "HARDNESSMARKET_" || suite ID; the counter never advances for these seeds.
contract ChallengeVectorsTest is Test {
    function check(Curves.Id curveId, uint256 seed, Curves.Point memory expected) private view {
        Curves.Point memory actual = Curves.derive(curveId, bytes32(seed));
        assertEq(actual.xHi, expected.xHi, "xHi");
        assertEq(actual.xLo, expected.xLo, "xLo");
        assertEq(actual.yHi, expected.yHi, "yHi");
        assertEq(actual.yLo, expected.yLo, "yLo");
    }

    function narrow(Curves.Id curveId, uint256 seed, uint256 x, uint256 y) private view {
        check(curveId, seed, Curves.point(0, x, 0, y));
    }

    function testSecp256k1ChallengeVectors() public view {
        // secp256k1_XMD:SHA-256_SSWU_RO_
        narrow(
            Curves.Id.Secp256k1,
            1,
            0x70a8d13f63758e5b5bdddb488294d449122a7767eee26c9d899d1be7979a6a84,
            0x18c2331c3ab040e11f0909e5c24764756753ff3728918b41787654d51eb52ff9
        );
        narrow(
            Curves.Id.Secp256k1,
            2,
            0x16c4acb079c1f4dc36c7a96198574a30c9ad124341b9742b47d0578cfb295951,
            0xa97c39bf8bdf39af2f8475ad19f8b026e817ebe34375e458f6816342af8f6fc6
        );
    }

    function testP256ChallengeVectors() public view {
        // P256_XMD:SHA-256_SSWU_RO_
        narrow(
            Curves.Id.P256,
            1,
            0x502449835fa255de0f5d56b5856965a5d90ede0683ee90a4800208e7506dad9c,
            0x2acf86df7c6fa3fed85bd24c33b5e4d006655c7bb475c5518c5afbedd96a6f48
        );
        narrow(
            Curves.Id.P256,
            2,
            0x350179cfae1391301e30fc3c78129e0da5ed316160ce7b67c7b5788f859968c4,
            0xf98528abf103d8c5c4b4c9f25ed6f9df7de2078fff9fcc8c05439d201b446923
        );
    }

    function testBn254ChallengeVectors() public view {
        // BN254G1_XMD:SHA-256_SVDW_RO_
        narrow(
            Curves.Id.Bn254,
            1,
            0x26d69060bcf3710c177252466dbbf0efaac9e4d5927c944ee2ff919ba1281a6a,
            0x1f69b4ffabfb7a6b3cba46a5333053da4a6a81565bdff7b635d8fd10486df76f
        );
        narrow(
            Curves.Id.Bn254,
            2,
            0x1c9af9a84962e53fb5d3f372d263c6eb477163f3f833238f1449f18d367e8370,
            0x2396c48d27bccdfbcc609c0c2b317815524a4311a0885f303854f7b86f105812
        );
    }

    function testEdwards25519ChallengeVectors() public view {
        // edwards25519_XMD:SHA-512_ELL2_RO_, after cofactor clearing.
        narrow(
            Curves.Id.Edwards25519,
            1,
            0x3e078cd691d262077f18789bb208782c7b9a4b0be34dca8c372f4a399c18050e,
            0x3efe20543bca9dbcaf4442df35e69c291263e6d25e43533a679118a7b678dfcf
        );
        narrow(
            Curves.Id.Edwards25519,
            2,
            0x203055918786803c3df60dbd3481262e567d176ea97c1e00ba194f73c7325894,
            0x35863d315ca63e7664f39e74d9c1a72202ec59ebbd93b6be7f436394d8304f33
        );
    }

    function testBls12G1ChallengeVector() public view {
        // BLS12381G1_XMD:SHA-256_SSWU_RO_
        check(
            Curves.Id.Bls12G1,
            1,
            Curves.point(
                0x145a0b150cf1c52f96162aa25971dfd4,
                0xaf7a20146b5303978a03dba382fa7a7fe3c785736f95653cfc203246e529282b,
                0x166f87310be12d3c677609045dbe1902,
                0x46481d268103458639a08de802a10e62d9ecfa46a8cca607889a3f3f0a9ddfba
            )
        );
        check(
            Curves.Id.Bls12G1,
            2,
            Curves.point(
                0x0da1c884aac76d27f184ced4a46f344a,
                0x03af46833a450cf2a321935cd78c7e1ab1dbfad024a1a1517fcd598074ecf422,
                0x1600ba68c97e5394ddf295cf24f90a74,
                0x6c2d2ae78d0e91aab36e8b63bc3ec17269d51cf0865f9fdaf4500145c7618770
            )
        );
    }
}
