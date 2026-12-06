// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {Curves} from "../src/Curves.sol";
import {Bls12G2} from "../src/curves/Bls12G2.sol";

/// @dev BLS12-381 G2. Points are (x real, y real, x imaginary, y imaginary), each `hi << 256 | lo`.
/// The RFC 9380 appendix J.10.1 vectors (suite BLS12381G2_XMD:SHA-256_SSWU_RO_, QUUX test DST) are copied from
/// the CFRG reference JSON. Challenge and scalar vectors come from py_ecc, which reproduces those RFC vectors.
contract Bls12G2Test is Test {
    bytes constant QUUX = "QUUX-V01-CS02-with-BLS12381G2_XMD:SHA-256_SSWU_RO_";

    function same(Curves.Point memory actual, Curves.Point memory expected) private pure {
        assertEq(keccak256(abi.encode(actual)), keccak256(abi.encode(expected)), "point");
    }

    function testRfc9380Vectors() public view {
        same(
            Curves.fromG2(Bls12G2.hashToCurve("", QUUX)),
            Curves.Point(
                0x141ebfbdca40eb85b87142e130ab689,
                0xc673cf60f1a3e98d69335266f30d9b8d4ac44c1038e9dcdd5393faf5c41fb78a,
                0x503921d7f6a12805e72940b963c0cf3,
                0x471c7b2a524950ca195d11062ee75ec076daf2d4bc358c4b190c0c98064fdd92,
                0x5cb8437535e20ecffaef7752baddf98,
                0x34139c38452458baeefab379ba13dff5bf5dd71b72418717047f5b0f37da03d,
                0x12424ac32561493f3fe3c260708a12b7,
                0xc620e7be00099a974e259ddc7d1f6395c3c811cdd19f1e8dbf3e9ecfdcbab8d6
            )
        );
        same(
            Curves.fromG2(Bls12G2.hashToCurve("abc", QUUX)),
            Curves.Point(
                0x2c2d18e033b960562aae3cab37a27ce,
                0xd80ccd5ba4b7fe0e7a210245129dbec7780ccc7954725f4168aff2787776e6,
                0x1787327b68159716a37440985269cf58,
                0x4bcb1e621d3a7202be6ea05c4cfe244aeb197642555a0645fb87bf7466b2ba48,
                0x139cddbccdc5e91b9623efd38c49f81a,
                0x6f83f175e80b06fc374de9eb4b41dfe4ca3a230ed250fbe3a2acf73a41177fd8,
                0xaa65dae3c8d732d10ecd2c50f8a1ba,
                0xf3001578f71c694e03866e9f3d49ac1e1ce70dd94a733534f106d4cec0eddd16
            )
        );
        same(
            Curves.fromG2(Bls12G2.hashToCurve("abcdef0123456789", QUUX)),
            Curves.Point(
                0x121982811d2491fde9ba7ed31ef9ca47,
                0x4f0e1501297f68c298e9f4c0028add35aea8bb83d53c08cfc007c1e005723cd0,
                0x5571a0f8d3c08d094576981f4a3b8ed,
                0xa0a8e771fcdcc8ecceaf1356a6acf17574518acb506e435b639353c2e14827c8,
                0x190d119345b94fbd15497bcba94ecf7d,
                0xb2cbfd1e1fe7da034d26cbba169fb3968288b3fafb265f9ebd380512a71c3f2c,
                0xbb5e7572275c567462d91807de76561,
                0x1490205a941a5a6af3b1691bfe596c31225d3aabdf15faff860cb4ef17c7c3be
            )
        );
        same(
            Curves.fromG2(
                Bls12G2.hashToCurve(
                    "q128_qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
                    QUUX
                )
            ),
            Curves.Point(
                0x19a84dd7248a1066f737cc34502ee555,
                0x5bd3c19f2ecdb3c7d9e24dc65d4e25e50d83f0f77105e955d78f4762d33c17da,
                0x14f81cd421617428bc3b9fe25afbb751,
                0xd934a00493524bc4e065635b0555084dd54679df1536101b2c979c0152d09192,
                0x934aba516a52d8ae479939a91998299,
                0xc76d39cc0c035cd18813bec433f587e2d7a4fef038260eef0cef4d02aae3eb91,
                0x9bcccfa036b4847c9950780733633f1,
                0x3619994394c23ff0b32fa6b795844f4a0673e20282d07bc69641cee04f5e5662
            )
        );
        same(
            Curves.fromG2(
                Bls12G2.hashToCurve(
                    "a512_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    QUUX
                )
            ),
            Curves.Point(
                0x1a6ba2f9a11fa5598b2d8ace0fbe0a0,
                0xeacb65deceb476fbbcb64fd24557c2f4b18ecfc5663e54ae16a84f5ab7f62534,
                0xb6798718c8aed24bc19cb27f866f1c9,
                0xeffcdbf92397ad6448b5c9db90d2b9da6cbabf48adc1adf59a1a28344e79d57e,
                0x11fca2ff525572795a801eed17eb1278,
                0x5887c7b63fb77a42be46ce4a34131d71f7a73e95fee3f812aea3de78b4d01569,
                0x3a47f8e6d1763ba0cad63d6114c0acc,
                0xbef65707825a511b251a660a9b3994249ae4e63fac38b23da0c398689ee2ab52
            )
        );
    }

    /// @dev hash_to_curve(I2OSP(seed, 32) || I2OSP(0, 32)) under "HARDNESSMARKET_BLS12381G2_XMD:SHA-256_SSWU_RO_".
    function testChallengeVectors() public view {
        same(
            Curves.derive(Curves.Id.Bls12G2, bytes32(uint256(1))),
            Curves.Point(
                0xa25e0d62ab0a4c72c81701e3098c9c1,
                0xb2d23f1f1f8b08d7e826df414705c3967e1225c31da9c75381170a17368debbd,
                0x6e696ab7926a3f227933b80ae3f81a0,
                0xcc38f492e9956d40e039b8675d3b576c8a87c7cd126dd1eb8252001b23b4e77c,
                0x14d55bf9ce927df3b380950629314d69,
                0x6b0a2ef3f15bcb1512c383d3266a2c0ff2e01e6d1d93d58595a6c421d26cae5c,
                0x5466690d16b1e631c7a3161f720e116,
                0xe6ae0bc3ea338ef688c56601bc1f12d59ec960e4706833b74109d173589213
            )
        );
        same(
            Curves.derive(Curves.Id.Bls12G2, bytes32(uint256(2))),
            Curves.Point(
                0x49dfe77985b5366da4efdf4472fa6a5,
                0x862394fea10e3e9fc7d2a8544dbc1401c2e682748e922cefb52e3b44ba1d98a5,
                0x687a68d84c2f71e93b7ceb91f68033,
                0x2860b353aaceda418d563a43555f9452bc15b5c9000566cc96dfd6accb1fcd29,
                0xae75527a3a3776ae4b4a20d990d76ed,
                0x5ae83e41758676d8f67a68c5903fd244598fd31315dee848b554cca9af6cc4fe,
                0x5aa3df6435ea0714113f727eda63dcf,
                0xdd520ce917cd7260846546bc11396d04a248188b18a30e05068ee8968192d540
            )
        );
    }

    function testScalarPatterns() public view {
        check(
            (1 << 254) + 1,
            Curves.Point(
                0xc10b65c69d9bc56fe02ae07e4269eb9,
                0xe1333bfa0887dd3ca82d781f5448e5acc9e52954bf7bcf4e6ef2ad816efd4f1b,
                0xcdb9f520f40ef886704b24b12f1eb9f,
                0x846c2a0c2a4ed983944cd66095fd0b76fd5efc09ba9f70f617f3a16b6eb40ffd,
                0x5fa393fb482a4f42a71131222691a3f,
                0x4b6a670a06ead766b5d6b76f0ee305ff00be45fef76ecd053dff975de082d5cf,
                0x3b3e190b539536c23d99e4a2203feaa,
                0xb013d21c5da30807369ab3af50d41856a85a5a0fb9122cdfa0801d249591b012
            )
        );
        check(
            (1 << 254) - 1,
            Curves.Point(
                0x189e17e695137e3e8a15137db2a7f9f9,
                0xdfe266f5044e3f032345283177dafda744def2423aefc3bc5a4323a27cfa96ac,
                0x12fbb5b98a2b313627b3692de8a3e33e,
                0xb03bacf1f549e6b4b73cb874a8be18cb14ef7ef080ad0749c1f9aa2e9c645bfa,
                0x966368a53008fb809724569179295ae,
                0xc38108be06d212307d1c8860a652596c1ecfc8679174d98230471f27aa3613df,
                0x45e61f35604c409ed6a4b904c250c2,
                0xa1da7204ab689544f58ab43a4fbaa299a7344750a0a3a030128be74e9b59992b
            )
        );
        check(
            MIXED >> 2,
            Curves.Point(
                0xd3dad75bbb115e40f03bc075061bf8f,
                0x7c531b028de86d4cad040e0135418a8942a05886f451ff7254e2d7081fcf3100,
                0x203f6fa803ca86b407fb62e0cd181f,
                0x4fe6f468acbdf3107876f605404505c31cafe87a7d56b8249da13bd2797e6948,
                0x2d9bc404ef7e32abcc9a8213c66edc4,
                0x17a415ca7e739797667d085a459cd87fc3ae8445d5e0e38b4afd33a738a461dc,
                0xdfa36406dbab68c0bd205df23a95df0,
                0xf46132bc23c6e4adde88226c33ac838000fa953d9fe2e8a70812625f19363c7d
            )
        );
    }

    uint256 private constant MIXED = 0xd939470bcda419f827a3a1f095cbd61e7a3b09ce83fb49c13cc9d36ba08ce2a1;

    function check(uint256 scalar, Curves.Point memory expected) private view {
        assertTrue(Curves.matches(Curves.Id.Bls12G2, scalar, expected), "reference multiple rejected");
        assertFalse(Curves.matches(Curves.Id.Bls12G2, scalar - 1, expected), "wrong scalar accepted");
    }

    function testDerivedInSubgroup() public view {
        Curves.Point memory derived = Curves.derive(Curves.Id.Bls12G2, keccak256("seed"));
        assertTrue(Bls12G2.inSubgroup(Curves.toG2(derived)));
        assertTrue(Bls12G2.inSubgroup(Bls12G2.generator()));
    }

    function testRejectsMalformedPoints() public view {
        Curves.Point memory generatorPoint = Curves.generator(Curves.Id.Bls12G2);
        // Dropping the imaginary parts leaves a point off the curve; it must not pass as G1 either.
        Curves.Point memory real =
            Curves.point(generatorPoint.xHi, generatorPoint.xLo, generatorPoint.yHi, generatorPoint.yLo);
        assertFalse(Curves.onCurve(Curves.Id.Bls12G2, real));
        assertFalse(Curves.matches(Curves.Id.Bls12G2, 1, real));
        assertFalse(Curves.matches(Curves.Id.Bls12G1, 1, generatorPoint));
        assertFalse(Curves.onCurve(Curves.Id.Bls12G1, generatorPoint));
        assertFalse(Curves.matches(Curves.Id.Secp256k1, 1, generatorPoint));
        assertFalse(Curves.onCurve(Curves.Id.Bls12G2, Curves.Point(0, 0, 0, 0, 0, 0, 0, 0)));
        Curves.Point memory wide = generatorPoint;
        wide.xImHi += 1 << 128;
        assertFalse(Curves.onCurve(Curves.Id.Bls12G2, wide));
        assertFalse(Curves.matches(Curves.Id.Bls12G2, 1, wide));
        assertFalse(Curves.matches(Curves.Id.Bls12G2, Curves.order(Curves.Id.Bls12G2) + 1, generatorPoint));
    }
}
