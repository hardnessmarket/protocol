// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {Curves} from "../src/Curves.sol";
import {PublicBreakRegistry} from "../src/PublicBreakRegistry.sol";
import {Bls12G1} from "../src/curves/Bls12G1.sol";

contract PublicBreakRegistryTest is Test {
    PublicBreakRegistry private registry;

    function setUp() public {
        registry = new PublicBreakRegistry();
    }

    function testRejectsWrongAndOutOfRangeScalarsForAllGroups() public {
        for (uint256 i; i <= uint256(type(Curves.Id).max); ++i) {
            Curves.Id curve = Curves.Id(i);
            assertFalse(registry.verify(curve, hex"00616263ff", "external verification transcript", 1));
            assertFalse(registry.verify(curve, "", "external verification transcript", 0));
            assertFalse(registry.verify(curve, "abc", "external verification transcript", Curves.order(curve)));
            vm.expectRevert(PublicBreakRegistry.InvalidPublicBreak.selector);
            registry.submit(curve, "abc", "external verification transcript", 1);
            assertEq(registry.firstBreakAt(curve), 0);
        }
    }

    function testPublicP256TranscriptMatchesPublishedCompressedPoint() public view {
        (Curves.Point memory target, bool identity) =
            Curves.hashToCurve(Curves.Id.P256, "p-256 is broken", "ECDLP-PROOF-V01-with-P256_XMD:SHA-256_SSWU_RO_");
        assertFalse(identity);
        assertEq(target.xLo, 0xd5ee5ee853eac4401a210b2f451ef59d61f769ffa89957c4e978286b24e26e39);
        assertEq(target.yLo % 2, 1);
    }

    function testRecordsFirstValidProofAndDoesNotAllowOverwrite() public {
        Curves.Id curve = Curves.Id.Bls12G1;
        bytes memory message = hex"00627265616bff";
        bytes memory dst = "external G1 transcript";
        Curves.Point memory target = Curves.negGenerator(curve);
        uint256 scalar = Curves.order(curve) - 1;
        // Only substitute the final hash-to-curve output for these exact bytes. Scalar multiplication is real.
        vm.mockCall(
            address(0x0b), _g1AddInput(message, dst), abi.encode(target.xHi, target.xLo, target.yHi, target.yLo)
        );
        assertTrue(registry.verify(curve, message, dst, scalar));
        assertFalse(registry.verify(curve, message, "different DST", scalar));
        assertFalse(registry.verify(curve, "different message", dst, scalar));
        assertFalse(registry.verify(curve, message, dst, 1));

        vm.warp(100);
        vm.expectEmit(true, false, false, true, address(registry));
        emit PublicBreakRegistry.PublicBreakRecorded(curve, 100, message, dst, scalar);
        vm.prank(address(0xbeef));
        registry.submit(curve, message, dst, scalar);
        assertEq(registry.firstBreakAt(curve), 100);
        assertEq(registry.firstBreakAt(Curves.Id.Bls12G2), 0);

        vm.warp(200);
        vm.expectRevert(PublicBreakRegistry.BreakAlreadyRecorded.selector);
        registry.submit(curve, message, dst, scalar);
        assertEq(registry.firstBreakAt(curve), 100);
    }

    function testRejectsEmptyDst() public view {
        assertFalse(registry.verify(Curves.Id.P256, "transcript", "", 1));
    }

    function testRejectsIdentityHashOutput() public {
        bytes memory message = "mock the identity";
        bytes memory dst = "external G1 transcript";
        vm.mockCall(address(0x0b), _g1AddInput(message, dst), new bytes(128));
        assertFalse(registry.verify(Curves.Id.Bls12G1, message, dst, 1));
        vm.expectRevert(PublicBreakRegistry.InvalidPublicBreak.selector);
        registry.submit(Curves.Id.Bls12G1, message, dst, 1);
    }

    function _g1AddInput(bytes memory message, bytes memory dst) private view returns (bytes memory) {
        (uint256 u0Hi, uint256 u0Lo, uint256 u1Hi, uint256 u1Lo) = Bls12G1.hashToField(message, dst);
        (uint256 x0Hi, uint256 x0Lo, uint256 y0Hi, uint256 y0Lo) = Bls12G1.mapToG1(u0Hi, u0Lo);
        (uint256 x1Hi, uint256 x1Lo, uint256 y1Hi, uint256 y1Lo) = Bls12G1.mapToG1(u1Hi, u1Lo);
        return abi.encode(x0Hi, x0Lo, y0Hi, y0Lo, x1Hi, x1Lo, y1Hi, y1Lo);
    }
}
