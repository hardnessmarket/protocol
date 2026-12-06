// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {Curves} from "../src/Curves.sol";

contract ScalarVectorsTest is Test {
    uint256 private constant MIXED = 0xd939470bcda419f827a3a1f095cbd61e7a3b09ce83fb49c13cc9d36ba08ce2a1;

    function testP256ScalarPatterns() public view {
        checkP256((1 << 255) + 1);
        checkP256(type(uint256).max - (1 << 224));
        checkP256(MIXED);
    }

    function testFuzzP256Scalar(uint256 seed) public view {
        checkP256(bound(seed, 1, Curves.order(Curves.Id.P256) - 1));
    }

    function checkP256(uint256 scalar) private view {
        (uint256 x, uint256 y) = vm.publicKeyP256(scalar);
        check(Curves.Id.P256, scalar, Curves.point(0, x, 0, y));
    }

    function testBn254ScalarPatterns() public view {
        checkBn254((1 << 253) + 1);
        checkBn254((3 << 252) - 1);
        checkBn254((1 << 253) | (MIXED >> 4));
    }

    function testFuzzBn254Scalar(uint256 seed) public view {
        checkBn254(bound(seed, 1, Curves.order(Curves.Id.Bn254) - 1));
    }

    function checkBn254(uint256 scalar) private view {
        // EIP-196 ECMUL, independent of the project's Solidity Weierstrass multiplier.
        (bool ok, bytes memory out) = address(7).staticcall(abi.encode(uint256(1), uint256(2), scalar));
        assertTrue(ok && out.length == 64, "missing ECMUL result");
        (uint256 x, uint256 y) = abi.decode(out, (uint256, uint256));
        check(Curves.Id.Bn254, scalar, Curves.point(0, x, 0, y));
    }

    // Golden vectors below were computed offline using Python 3.8+ integer arithmetic.
    // Reproduce with the EIP-2537 G1 generator or the RFC 8032 section 5.1 base point
    // (integer affine coordinates; no Ed25519 seed hashing, clamping or byte reversal):
    //
    // def mul(k, G, add):
    //     R, Q = None, G
    //     while k:
    //         if k & 1: R = Q if R is None else add(R, Q)
    //         Q, k = add(Q, Q), k >> 1
    //     return R
    //
    // def bls(P, Q):                       # p = BLS12-381 base field prime
    //     (x,y),(u,v) = P,Q
    //     m = 3*x*x*pow(2*y,-1,p) if P == Q else (v-y)*pow(u-x,-1,p)
    //     X = (m*m-x-u) % p
    //     return X,(m*(x-X)-y) % p
    //
    // def ed(P, Q):                        # p = 2**255-19
    //     (x,y),(u,v) = P,Q
    //     t = -121665*pow(121666,-1,p)*x*y*u*v % p
    //     return (x*v+y*u)*pow(1+t,-1,p)%p, (y*v+x*u)*pow(1-t,-1,p)%p
    //
    // For each BLS coordinate c, divmod(c, 2**256) yields the Solidity (hi,lo).
    function testBlsG1ScalarPatterns() public view {
        check(
            Curves.Id.Bls12G1,
            (1 << 254) + 1,
            Curves.point(
                0x0d4956d3f0a94f4e13632f298cdd7282,
                0x70d13d54da3d656ed6cb9e5f7f97b4226e8a3b670c801a4831dc853e76a783ed,
                0x0cfd67059302def2cf12da946b6aafef,
                0x9ab1be071a7d1a3ad63c94faf45b1143a767f359169c3d636060463e9f4f608a
            )
        );
        check(
            Curves.Id.Bls12G1,
            (1 << 254) - 1,
            Curves.point(
                0x16ad4c5cb7140df5b1d310f67e4d2175,
                0xd25ff6355458b2b268bb845cddfbb1f7e8878a48df8986c00e43939c6910872e,
                0x0464e74f744d4f4486a697c2ed93c9de,
                0x7e2edc000988f54f0b1a19c77b0329eef331702c1677adbdb7228a372be88b12
            )
        );
        check(
            Curves.Id.Bls12G1,
            MIXED >> 2,
            Curves.point(
                0x033174be077f30a1eb0619063a874dc1,
                0x64eb8e50ce2402d763957046202ffd7ace7f9705b5904145adbb3f8524bf6f4f,
                0x104549feddc5e80a0fe04c3141ab678c,
                0xac7c0e19eee68af45756568836bdd88573cdaf4ffc689b37ce699f1213a5bb26
            )
        );
    }

    function testEdwards25519ScalarPatterns() public view {
        check(
            Curves.Id.Edwards25519,
            (1 << 252) + 1,
            Curves.point(
                0,
                0x1d162dc42f4950ad031a83869a798ce09cc7a3924cb767a7688a5a76c4c49563,
                0,
                0x4d0a52ba38854736e05d05d624c03d954e9394e6cb36b1fcc2a024c23d6173cc
            )
        );
        check(
            Curves.Id.Edwards25519,
            (1 << 252) - 1,
            Curves.point(
                0,
                0x54ea7aac33f77149a20518e5af21b28a34d19f1843363ff4ff6420c82ea24227,
                0,
                0x492510ef87e6cd33d7796d47e85d1f1d242bed4d25ce6e455d9bbf9c09e416ee
            )
        );
        check(
            Curves.Id.Edwards25519,
            MIXED >> 4,
            Curves.point(
                0,
                0x16479d8689ad9e38b59c13129ebf20904a7320b5751dc1fad6a2ece76a54451e,
                0,
                0x13277f675b6e817ff799892c24d106135773a183e5bb47e9faee8841eb039761
            )
        );
    }

    function check(Curves.Id curveId, uint256 scalar, Curves.Point memory expected) private view {
        assertTrue(Curves.matches(curveId, scalar, expected), "reference multiple rejected");
        assertFalse(Curves.matches(curveId, scalar == 1 ? 2 : scalar - 1, expected), "wrong scalar accepted");
    }
}
