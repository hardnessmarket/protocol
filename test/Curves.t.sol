// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {Curves} from "../src/Curves.sol";
import {Bls12G1} from "../src/curves/Bls12G1.sol";
import {Bn254} from "../src/curves/Bn254.sol";
import {Edwards25519} from "../src/curves/Edwards25519.sol";
import {P256} from "../src/curves/P256.sol";
import {Secp256k1} from "../src/curves/Secp256k1.sol";
import {Weierstrass} from "../src/curves/Weierstrass.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

contract CurvesTest is Test {
    function testRegisteredCurves() public view {
        bytes32 seed = keccak256("seed");
        Curves.Point memory previous;
        for (uint256 i; i <= uint256(type(Curves.Id).max); ++i) {
            Curves.Id curveId = Curves.Id(i);
            Curves.Point memory generatorPoint = Curves.generator(curveId);
            uint256 order = Curves.order(curveId);
            assertTrue(generatorPoint.yHi != 0 || generatorPoint.yLo != 0, "gy");
            assertEq(order % 2, 1, "odd n");
            assertGt(order, 2, "n");
            assertTrue(Curves.onCurve(curveId, generatorPoint), "G");
            assertTrue(Curves.matches(curveId, 1, generatorPoint), "1");
            assertFalse(Curves.matches(curveId, 0, generatorPoint), "0");
            assertFalse(Curves.matches(curveId, order, generatorPoint), "order");
            Curves.Point memory neg = Curves.negGenerator(curveId);
            assertTrue(Curves.onCurve(curveId, neg), "-G");
            assertTrue(Curves.matches(curveId, order - 1, neg), "n-1");
            assertFalse(Curves.matches(curveId, 1, neg), "-1");
            Curves.Point memory derived = Curves.derive(curveId, seed);
            // Counter 0: hash_to_curve(seed || I2OSP(0, 32)) under the market DST.
            (Curves.Point memory hashed, bool identity) =
                Curves.hashToCurve(curveId, abi.encodePacked(seed, uint256(0)), Curves.marketDST(curveId));
            assertFalse(identity, "identity");
            assertEq(abi.encode(derived), abi.encode(hashed), "hash point");
            if (curveId == Curves.Id.Edwards25519) {
                assertTrue(Edwards25519.inSubgroup(derived.xLo, derived.yLo), "subgroup");
            }
            assertTrue(Curves.onCurve(curveId, derived), "derived");
            assertTrue(
                i == 0 || derived.xHi != previous.xHi || derived.xLo != previous.xLo || derived.yHi != previous.yHi
                    || derived.yLo != previous.yLo || derived.xImLo != previous.xImLo,
                "distinct"
            );
            previous = derived;
            if (curveId != Curves.Id.Bls12G1 && curveId != Curves.Id.Bls12G2 && curveId != Curves.Id.Edwards25519) {
                Weierstrass.Curve memory parameters = Curves.curve(curveId);
                assertEq(parameters.fieldModulus % 4, 3, "mod 4");
                assertEq(generatorPoint.xHi, 0, "narrow x");
                assertEq(derived.xHi, 0, "narrow derived");
            }
        }
    }

    function testP256ParametersAndVectors() public view {
        assertEq(P256.P, 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF);
        assertEq(P256.N, 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551);
        assertEq(P256.A, P256.P - 3);
        assertEq(P256.B, 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B);
        assertEq(P256.GX, 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296);
        assertEq(P256.GY, 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5);
        // 2G exercises doubling with a = p - 3. 3G adds G afterwards.
        assertTrue(
            Curves.matches(
                Curves.Id.P256,
                2,
                pt(
                    0x7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978,
                    0x07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1
                )
            )
        );
        assertTrue(
            Curves.matches(
                Curves.Id.P256,
                3,
                pt(
                    0x5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c,
                    0x8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032
                )
            )
        );
        // RFC 6979 A.2.5 P-256 public key.
        assertTrue(
            Curves.matches(
                Curves.Id.P256,
                0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721,
                pt(
                    0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6,
                    0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
                )
            )
        );
        assertFalse(Curves.matches(Curves.Id.P256, Secp256k1.N - 1, Curves.generator(Curves.Id.P256)));
        assertFalse(
            Curves.matches(
                Curves.Id.Secp256k1,
                2,
                pt(
                    0x7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978,
                    0x07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1
                )
            )
        );
    }

    function testBls12G1ParametersAndVectors() public view {
        assertEq(Bls12G1.P_HI, 0x1a0111ea397fe69a4b1ba7b6434bacd7);
        assertEq(Bls12G1.P_LO, 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab);
        assertEq(Bls12G1.P_LO % 4, 3);
        assertEq(Bls12G1.N, 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001);
        assertEq(Bls12G1.GX_HI, 0x17f1d3a73197d7942695638c4fa9ac0f);
        assertEq(Bls12G1.GX_LO, 0xc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb);
        assertEq(Bls12G1.GY_HI, 0x08b3f481e3aaa0f1a09e30ed741d8ae4);
        assertEq(Bls12G1.GY_LO, 0xfcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1);
        assertTrue(
            Curves.matches(
                Curves.Id.Bls12G1,
                2,
                wide(
                    0x0572cbea904d67468808c8eb50a9450c,
                    0x9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e,
                    0x166a9d8cabc673a322fda673779d8e38,
                    0x22ba3ecb8670e461f73bb9021d5fd76a4c56d9d4cd16bd1bba86881979749d28
                )
            )
        );
        assertTrue(
            Curves.matches(
                Curves.Id.Bls12G1,
                3,
                wide(
                    0x09ece308f9d1f0131765212deca99697,
                    0xb112d61f9be9a5f1f3780a51335b3ff981747a0b2ca2179b96d2c0c9024e5224,
                    0x032b80d3a6f5b09f8a84623389c5f80c,
                    0xa69a0cddabc3097f9d9c27310fd43be6e745256c634af45ca3473b0590ae30d1
                )
            )
        );
        assertTrue(
            Curves.matches(
                Curves.Id.Bls12G1,
                0x539,
                wide(
                    0x054262641262cb9e056a8512808ea686,
                    0x4d903dbcad713fd6da8dddfa5ce40d85612c912063ace060ed8c4bf005bab839,
                    0x07b3747e7935d03c35ad47793c8ac7af,
                    0x7e5e80b862d5be97d77ee8eb153d7eaf19fcba2c7d011581a0c6ee80f44b014e
                )
            )
        );
        bytes32 seed = keccak256("seed");
        (uint256 u0Hi, uint256 u0Lo, uint256 u1Hi, uint256 u1Lo) =
            Bls12G1.hashToField(abi.encodePacked(seed, uint256(0)), Bls12G1.DST);
        assertEq(u0Hi, 0x1232739383e2afaa81ebc730bb8a7d23);
        assertEq(u0Lo, 0xf47d0457504aa5f3fdf2d4c824ed826a5945c4bb66c6c81d6ddc8f561fce7d48);
        assertEq(u1Hi, 0x15a95722c4a95d6fdc024122c828e4fb);
        assertEq(u1Lo, 0x757f997a75f2a441891c8a67aedf220c39d84e8884455c866f1346cf77655103);
        (uint256 x0Hi, uint256 x0Lo, uint256 y0Hi, uint256 y0Lo) = Bls12G1.mapToG1(u0Hi, u0Lo);
        (uint256 x1Hi, uint256 x1Lo, uint256 y1Hi, uint256 y1Lo) = Bls12G1.mapToG1(u1Hi, u1Lo);
        (uint256 sxHi, uint256 sxLo, uint256 syHi, uint256 syLo) =
            Bls12G1.add(x0Hi, x0Lo, y0Hi, y0Lo, x1Hi, x1Lo, y1Hi, y1Lo);
        Curves.Point memory derived = Curves.derive(Curves.Id.Bls12G1, seed);
        assertEq(derived.xHi, sxHi);
        assertEq(derived.xLo, sxLo);
        assertEq(derived.yHi, syHi);
        assertEq(derived.yLo, syLo);
        assertTrue(derived.xHi != 0 || derived.xLo != 0 || derived.yHi != 0 || derived.yLo != 0, "identity");
        assertTrue(Bls12G1.inSubgroup(derived.xHi, derived.xLo, derived.yHi, derived.yLo), "subgroup");
        assertTrue(Curves.matches(Curves.Id.Bls12G1, Bls12G1.N - 1, Curves.negGenerator(Curves.Id.Bls12G1)));
        assertFalse(Curves.matches(Curves.Id.Secp256k1, 1, Curves.generator(Curves.Id.Bls12G1)));
    }

    function testBlsSubgroupRejectsNoncanonicalPadding() public view {
        assertTrue(Bls12G1.inSubgroup(Bls12G1.GX_HI, Bls12G1.GX_LO, Bls12G1.GY_HI, Bls12G1.GY_LO));
        uint256 paddingBit = uint256(1) << 128;
        assertFalse(Bls12G1.inSubgroup(Bls12G1.GX_HI | paddingBit, Bls12G1.GX_LO, Bls12G1.GY_HI, Bls12G1.GY_LO));
        assertFalse(Bls12G1.inSubgroup(Bls12G1.GX_HI, Bls12G1.GX_LO, Bls12G1.GY_HI | paddingBit, Bls12G1.GY_LO));
    }

    function testBlsSubgroupRejectsTorsion() public view {
        // (0, 2) lies on y² = x³ + 4. Its tangent is horizontal, so twice the point is its negative (order 3).
        assertTrue(Bls12G1.inSubgroup(0, 0, 0, 0)); // Identity is in the subgroup.
        assertFalse(Bls12G1.inSubgroup(0, 0, 0, 2));
    }

    function testEdwardsSubgroupRejectsTorsion() public view {
        // (0, -1) doubles to the identity, but is not in the odd-order subgroup.
        assertTrue(Edwards25519.onCurve(0, Edwards25519.P - 1));
        assertTrue(Edwards25519.inSubgroup(0, 1));
        assertFalse(Edwards25519.inSubgroup(0, Edwards25519.P - 1));
    }

    function testBn254ParametersAndVectors() public view {
        assertEq(Bn254.P, 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47);
        assertEq(Bn254.N, 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001);
        assertEq(Bn254.A, 0);
        assertEq(Bn254.B, 3);
        assertEq(Bn254.GX, 1);
        assertEq(Bn254.GY, 2);
        assertTrue(
            Curves.matches(
                Curves.Id.Bn254,
                2,
                pt(
                    0x030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3,
                    0x15ed738c0e0a7c92e7845f96b2ae9c0a68a6a449e3538fc7ff3ebf7a5a18a2c4
                )
            )
        );
        assertTrue(
            Curves.matches(
                Curves.Id.Bn254,
                3,
                pt(
                    0x0769bf9ac56bea3ff40232bcb1b6bd159315d84715b8e679f2d355961915abf0,
                    0x2ab799bee0489429554fdb7c8d086475319e63b40b9c5b57cdf1ff3dd9fe2261
                )
            )
        );
        assertTrue(
            Curves.matches(
                Curves.Id.Bn254,
                0x539,
                pt(
                    0x26578c46722826d18dc5f5a954c65c5c78e0d215a465356502ff8f002aff36ef,
                    0x2524a899385bb45de0b40f07c5f32a86174af7651e6b507e75dece884abad08a
                )
            )
        );
        assertFalse(Curves.matches(Curves.Id.Secp256k1, 1, Curves.generator(Curves.Id.Bn254)));
    }

    function testEdwards25519ParametersAndVectors() public view {
        assertEq(Edwards25519.P, 2 ** 255 - 19);
        assertEq(Edwards25519.N, 2 ** 252 + 27742317777372353535851937790883648493);
        assertEq(Edwards25519.P % 8, 5);
        assertEq(
            Edwards25519.D, mulmod(Edwards25519.P - 121665, Math.invModPrime(121666, Edwards25519.P), Edwards25519.P)
        );
        assertEq(mulmod(Edwards25519.SQRT_M1, Edwards25519.SQRT_M1, Edwards25519.P), Edwards25519.P - 1);
        // RFC 8032 base point. y = 4/5, and x is even.
        assertEq(Edwards25519.BX, 15112221349535400772501151409588531511454012693041857206046113283949847762202);
        assertEq(Edwards25519.BY, 46316835694926478169428394003475163141307993866256225615783033603165251855960);
        assertTrue(
            Curves.matches(
                Curves.Id.Edwards25519,
                2,
                pt(
                    0x36ab384c9f5a046c3d043b7d1833e7ac080d8e4515d7a45f83c5a14e2843ce0e,
                    0x2260cdf3092329c21da25ee8c9a21f5697390f51643851560e5f46ae6af8a3c9
                )
            )
        );
        assertTrue(
            Curves.matches(
                Curves.Id.Edwards25519,
                3,
                pt(
                    0x67ae9c4a22928f491ff4ae743edac83a6343981981624886ac62485fd3f8e25c,
                    0x1267b1d177ee69aba126a18e60269ef79f16ec176724030402c3684878f5b4d4
                )
            )
        );
        assertTrue(
            Curves.matches(
                Curves.Id.Edwards25519,
                0x539,
                pt(
                    0x1dd187a2fbaac082d72b2b46641a3105c35be9a13ddcdee39e694907a83d0eaa,
                    0x7de1ad90d0354ea147e0c65629cd740b82de97e8ab1fd1fff3b289af867acdbe
                )
            )
        );
        assertFalse(Curves.matches(Curves.Id.Edwards25519, 1, wide(1, Edwards25519.BX, 0, Edwards25519.BY)));
        Curves.Point memory derived = Curves.derive(Curves.Id.Edwards25519, keccak256("seed"));
        assertEq(derived.xHi, 0);
        assertEq(derived.yHi, 0);
        assertTrue(Edwards25519.inSubgroup(derived.xLo, derived.yLo), "subgroup");
        assertFalse(Curves.matches(Curves.Id.Secp256k1, 1, Curves.generator(Curves.Id.Edwards25519)));
    }

    function pt(uint256 x, uint256 y) private pure returns (Curves.Point memory) {
        return Curves.point(0, x, 0, y);
    }

    function wide(uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo) private pure returns (Curves.Point memory) {
        return Curves.point(xHi, xLo, yHi, yLo);
    }
}
