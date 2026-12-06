// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {Bn254} from "../src/curves/Bn254.sol";
import {Edwards25519} from "../src/curves/Edwards25519.sol";
import {HashToField} from "../src/curves/HashToField.sol";
import {P256} from "../src/curves/P256.sol";
import {Secp256k1} from "../src/curves/Secp256k1.sol";

/// @dev Published hash_to_curve vectors with their QUUX test DSTs: RFC 9380 appendices J.1.1, J.5.1, J.8.1 and K.1, K.3.
/// RFC 9380 defines no BN254 suite; its vectors are gnark-crypto's BN254G1_XMD:SHA-256_SVDW_RO_ (ecc/bn254).
contract HashToCurveVectorsTest is Test {
    function repeat(bytes1 character, uint256 count) private pure returns (bytes memory out) {
        out = new bytes(count);
        for (uint256 i; i < count; ++i) {
            out[i] = character;
        }
    }

    function secp(bytes memory message, uint256 x, uint256 y) private view {
        (uint256 hashedX, uint256 hashedY, bool infinity) =
            Secp256k1.hashToCurve(message, "QUUX-V01-CS02-with-secp256k1_XMD:SHA-256_SSWU_RO_");
        assertFalse(infinity);
        assertEq(hashedX, x, "x");
        assertEq(hashedY, y, "y");
    }

    function p256(bytes memory message, uint256 x, uint256 y) private view {
        (uint256 hashedX, uint256 hashedY, bool infinity) =
            P256.hashToCurve(message, "QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_");
        assertFalse(infinity);
        assertEq(hashedX, x, "x");
        assertEq(hashedY, y, "y");
    }

    function bn254(bytes memory message, uint256 x, uint256 y) private view {
        (uint256 hashedX, uint256 hashedY, bool infinity) =
            Bn254.hashToCurve(message, "QUUX-V01-CS02-with-BN254G1_XMD:SHA-256_SVDW_RO_");
        assertFalse(infinity);
        assertEq(hashedX, x, "x");
        assertEq(hashedY, y, "y");
    }

    function ed25519(bytes memory message, uint256 x, uint256 y) private view {
        (uint256 hashedX, uint256 hashedY) =
            Edwards25519.hashToCurve(message, "QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_RO_");
        assertEq(hashedX, x, "x");
        assertEq(hashedY, y, "y");
    }

    function testSecp256k1Rfc9380Vectors() public view {
        secp(
            "",
            0xc1cae290e291aee617ebaef1be6d73861479c48b841eaba9b7b5852ddfeb1346,
            0x64fa678e07ae116126f08b022a94af6de15985c996c3a91b64c406a960e51067
        );
        secp(
            "abc",
            0x3377e01eab42db296b512293120c6cee72b6ecf9f9205760bd9ff11fb3cb2c4b,
            0x7f95890f33efebd1044d382a01b1bee0900fb6116f94688d487c6c7b9c8371f6
        );
        secp(
            "abcdef0123456789",
            0xbac54083f293f1fe08e4a70137260aa90783a5cb84d3f35848b324d0674b0e3a,
            0x4436476085d4c3c4508b60fcf4389c40176adce756b398bdee27bca19758d828
        );
        secp(
            bytes.concat(bytes("q128_"), repeat("q", 128)),
            0xe2167bc785333a37aa562f021f1e881defb853839babf52a7f72b102e41890e9,
            0xf2401dd95cc35867ffed4f367cd564763719fbc6a53e969fb8496a1e6685d873
        );
        secp(
            bytes.concat(bytes("a512_"), repeat("a", 512)),
            0xe3c8d35aaaf0b9b647e88a0a0a7ee5d5bed5ad38238152e4e6fd8c1f8cb7c998,
            0x8446eeb6181bf12f56a9d24e262221cc2f0c4725c7e3803024b5888ee5823aa6
        );
    }

    function testP256Rfc9380Vectors() public view {
        p256(
            "",
            0x2c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4,
            0x8a7a74985cc5c776cdfe4b1f19884970453912e9d31528c060be9ab5c43e8415
        );
        p256(
            "abc",
            0x0bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f,
            0x5c41b3d0731a27a7b14bc0bf0ccded2d8751f83493404c84a88e71ffd424212e
        );
        p256(
            "abcdef0123456789",
            0x65038ac8f2b1def042a5df0b33b1f4eca6bff7cb0f9c6c1526811864e544ed80,
            0xcad44d40a656e7aff4002a8de287abc8ae0482b5ae825822bb870d6df9b56ca3
        );
        p256(
            bytes.concat(bytes("q128_"), repeat("q", 128)),
            0x4be61ee205094282ba8a2042bcb48d88dfbb609301c49aa8b078533dc65a0b5d,
            0x98f8df449a072c4721d241a3b1236d3caccba603f916ca680f4539d2bfb3c29e
        );
        p256(
            bytes.concat(bytes("a512_"), repeat("a", 512)),
            0x457ae2981f70ca85d8e24c308b14db22f3e3862c5ea0f652ca38b5e49cd64bc5,
            0xecb9f0eadc9aeed232dabc53235368c1394c78de05dd96893eefa62b0f4757dc
        );
    }

    function testEdwards25519Rfc9380Vectors() public view {
        ed25519(
            "",
            0x3c3da6925a3c3c268448dcabb47ccde5439559d9599646a8260e47b1e4822fc6,
            0x09a6c8561a0b22bef63124c588ce4c62ea83a3c899763af26d795302e115dc21
        );
        ed25519(
            "abc",
            0x608040b42285cc0d72cbb3985c6b04c935370c7361f4b7fbdb1ae7f8c1a8ecad,
            0x1a8395b88338f22e435bbd301183e7f20a5f9de643f11882fb237f88268a5531
        );
        ed25519(
            "abcdef0123456789",
            0x6d7fabf47a2dc03fe7d47f7dddd21082c5fb8f86743cd020f3fb147d57161472,
            0x53060a3d140e7fbcda641ed3cf42c88a75411e648a1add71217f70ea8ec561a6
        );
        ed25519(
            bytes.concat(bytes("q128_"), repeat("q", 128)),
            0x5fb0b92acedd16f3bcb0ef83f5c7b7a9466b5f1e0d8d217421878ea3686f8524,
            0x2eca15e355fcfa39d2982f67ddb0eea138e2994f5956ed37b7f72eea5e89d2f7
        );
        ed25519(
            bytes.concat(bytes("a512_"), repeat("a", 512)),
            0x0efcfde5898a839b00997fbe40d2ebe950bc81181afbd5cd6b9618aa336c1e8c,
            0x6dc2fc04f266c5c27f236a80b14f92ccd051ef1ff027f26a07f8c0f327d8f995
        );
    }

    function testBn254SvdwVectors() public view {
        bn254(
            "",
            0x0a976ab906170db1f9638d376514dbf8c42aef256a54bbd48521f20749e59e86,
            0x02925ead66b9e68bfc309b014398640ab55f6619ab59bc1fab2210ad4c4d53d5
        );
        bn254(
            "abc",
            0x23f717bee89b1003957139f193e6be7da1df5f1374b26a4643b0378b5baf53d1,
            0x04142f826b71ee574452dbc47e05bc3e1a647478403a7ba38b7b93948f4e151d
        );
        bn254(
            "abcdef0123456789",
            0x187dbf1c3c89aceceef254d6548d7163fdfa43084145f92c4c91c85c21442d4a,
            0x0abd99d5b0000910b56058f9cc3b0ab0a22d47cf27615f588924fac1e5c63b4d
        );
    }

    function testExpandMessageXmdSha256() public pure {
        bytes memory dst = "QUUX-V01-CS02-with-expander-SHA256-128";
        assertEq(
            HashToField.expandXmdSha256("", dst, 32),
            hex"68a985b87eb6b46952128911f2a4412bbc302a9d759667f87f7a21d803f07235"
        );
        assertEq(
            HashToField.expandXmdSha256("abc", dst, 32),
            hex"d8ccab23b5985ccea865c6c97b6e5b8350e794e603b4b97902f53a8a0d605615"
        );
        assertEq(
            HashToField.expandXmdSha256("abcdef0123456789", dst, 32),
            hex"eff31487c770a893cfb36f912fbfcbff40d5661771ca4b2cb4eafe524333f5c1"
        );
        assertEq(
            HashToField.expandXmdSha256(bytes.concat(bytes("q128_"), repeat("q", 128)), dst, 32),
            hex"b23a1d2b4d97b2ef7785562a7e8bac7eed54ed6e97e29aa51bfe3f12ddad1ff9"
        );
        assertEq(
            HashToField.expandXmdSha256(bytes.concat(bytes("a512_"), repeat("a", 512)), dst, 32),
            hex"4623227bcc01293b8c130bf771da8c298dede7383243dc0993d2d94823958c4c"
        );
        assertEq(
            HashToField.expandXmdSha256("", dst, 128),
            hex"af84c27ccfd45d41914fdff5df25293e221afc53d8ad2ac06d5e3e29485dadbee0d121587713a3e0dd4d5e69e93eb7cd4f5df4cd103e188cf60cb02edc3edf18eda8576c412b18ffb658e3dd6ec849469b979d444cf7b26911a08e63cf31f9dcc541708d3491184472c2c29bb749d4286b004ceb5ee6b9a7fa5b646c993f0ced"
        );
        assertEq(
            HashToField.expandXmdSha256("abc", dst, 128),
            hex"abba86a6129e366fc877aab32fc4ffc70120d8996c88aee2fe4b32d6c7b6437a647e6c3163d40b76a73cf6a5674ef1d890f95b664ee0afa5359a5c4e07985635bbecbac65d747d3d2da7ec2b8221b17b0ca9dc8a1ac1c07ea6a1e60583e2cb00058e77b7b72a298425cd1b941ad4ec65e8afc50303a22c0f99b0509b4c895f40"
        );
        assertEq(
            HashToField.expandXmdSha256("abcdef0123456789", dst, 128),
            hex"ef904a29bffc4cf9ee82832451c946ac3c8f8058ae97d8d629831a74c6572bd9ebd0df635cd1f208e2038e760c4994984ce73f0d55ea9f22af83ba4734569d4bc95e18350f740c07eef653cbb9f87910d833751825f0ebefa1abe5420bb52be14cf489b37fe1a72f7de2d10be453b2c9d9eb20c7e3f6edc5a60629178d9478df"
        );
        assertEq(
            HashToField.expandXmdSha256(bytes.concat(bytes("q128_"), repeat("q", 128)), dst, 128),
            hex"80be107d0884f0d881bb460322f0443d38bd222db8bd0b0a5312a6fedb49c1bbd88fd75d8b9a09486c60123dfa1d73c1cc3169761b17476d3c6b7cbbd727acd0e2c942f4dd96ae3da5de368d26b32286e32de7e5a8cb2949f866a0b80c58116b29fa7fabb3ea7d520ee603e0c25bcaf0b9a5e92ec6a1fe4e0391d1cdbce8c68a"
        );
        assertEq(
            HashToField.expandXmdSha256(bytes.concat(bytes("a512_"), repeat("a", 512)), dst, 128),
            hex"546aff5444b5b79aa6148bd81728704c32decb73a3ba76e9e75885cad9def1d06d6792f8a7d12794e90efed817d96920d728896a4510864370c207f99bd4a608ea121700ef01ed879745ee3e4ceef777eda6d9e5e38b90c86ea6fb0b36504ba4a45d22e86f6db5dd43d98a294bebb9125d5b794e9d2a81181066eb954966a487"
        );
    }

    function testExpandMessageXmdSha512() public pure {
        bytes memory dst = "QUUX-V01-CS02-with-expander-SHA512-256";
        assertEq(
            HashToField.expandXmdSha512("", dst, 32),
            hex"6b9a7312411d92f921c6f68ca0b6380730a1a4d982c507211a90964c394179ba"
        );
        assertEq(
            HashToField.expandXmdSha512("abc", dst, 32),
            hex"0da749f12fbe5483eb066a5f595055679b976e93abe9be6f0f6318bce7aca8dc"
        );
        assertEq(
            HashToField.expandXmdSha512("abcdef0123456789", dst, 32),
            hex"087e45a86e2939ee8b91100af1583c4938e0f5fc6c9db4b107b83346bc967f58"
        );
        assertEq(
            HashToField.expandXmdSha512(bytes.concat(bytes("q128_"), repeat("q", 128)), dst, 32),
            hex"7336234ee9983902440f6bc35b348352013becd88938d2afec44311caf8356b3"
        );
        assertEq(
            HashToField.expandXmdSha512(bytes.concat(bytes("a512_"), repeat("a", 512)), dst, 32),
            hex"57b5f7e766d5be68a6bfe1768e3c2b7f1228b3e4b3134956dd73a59b954c66f4"
        );
        assertEq(
            HashToField.expandXmdSha512("", dst, 128),
            hex"41b037d1734a5f8df225dd8c7de38f851efdb45c372887be655212d07251b921b052b62eaed99b46f72f2ef4cc96bfaf254ebbbec091e1a3b9e4fb5e5b619d2e0c5414800a1d882b62bb5cd1778f098b8eb6cb399d5d9d18f5d5842cf5d13d7eb00a7cff859b605da678b318bd0e65ebff70bec88c753b159a805d2c89c55961"
        );
        assertEq(
            HashToField.expandXmdSha512("abc", dst, 128),
            hex"7f1dddd13c08b543f2e2037b14cefb255b44c83cc397c1786d975653e36a6b11bdd7732d8b38adb4a0edc26a0cef4bb45217135456e58fbca1703cd6032cb1347ee720b87972d63fbf232587043ed2901bce7f22610c0419751c065922b488431851041310ad659e4b23520e1772ab29dcdeb2002222a363f0c2b1c972b3efe1"
        );
        assertEq(
            HashToField.expandXmdSha512("abcdef0123456789", dst, 128),
            hex"3f721f208e6199fe903545abc26c837ce59ac6fa45733f1baaf0222f8b7acb0424814fcb5eecf6c1d38f06e9d0a6ccfbf85ae612ab8735dfdf9ce84c372a77c8f9e1c1e952c3a61b7567dd0693016af51d2745822663d0c2367e3f4f0bed827feecc2aaf98c949b5ed0d35c3f1023d64ad1407924288d366ea159f46287e61ac"
        );
        assertEq(
            HashToField.expandXmdSha512(bytes.concat(bytes("q128_"), repeat("q", 128)), dst, 128),
            hex"b799b045a58c8d2b4334cf54b78260b45eec544f9f2fb5bd12fb603eaee70db7317bf807c406e26373922b7b8920fa29142703dd52bdf280084fb7ef69da78afdf80b3586395b433dc66cde048a258e476a561e9deba7060af40adf30c64249ca7ddea79806ee5beb9a1422949471d267b21bc88e688e4014087a0b592b695ed"
        );
        assertEq(
            HashToField.expandXmdSha512(bytes.concat(bytes("a512_"), repeat("a", 512)), dst, 128),
            hex"05b0bfef265dcee87654372777b7c44177e2ae4c13a27f103340d9cd11c86cb2426ffcad5bd964080c2aee97f03be1ca18e30a1f14e27bc11ebbd650f305269cc9fb1db08bf90bfc79b42a952b46daf810359e7bc36452684784a64952c343c52e5124cd1f71d474d5197fefc571a92929c9084ffe1112cf5eea5192ebff330b"
        );
    }

    function testExpandMessageXmdOversizeDst() public pure {
        bytes memory dst = repeat("D", 256);
        assertEq(
            HashToField.expandXmdSha256("abc", dst, 32),
            hex"6740aa44fee566214fb621cb01c7b751942de09a1454ff5021c1d14e7bdbf877"
        );
        assertEq(
            HashToField.expandXmdSha512("abc", dst, 32),
            hex"7201d67c8b241a36b91a66ff6220eba5802f6bd30185fc682529aa05c5f8c4e1"
        );
    }

    function testSha512() public pure {
        sha512Is(
            "",
            hex"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        sha512Is(
            "abc",
            hex"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        sha512Is(
            repeat("a", 111),
            hex"fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef86818196921760b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2"
        );
        sha512Is(
            repeat("a", 112),
            hex"c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca"
        );
        sha512Is(
            repeat("a", 239),
            hex"52c853cb8d907f3d4d6b889beb027985d7c273486d75f8baf26f80d24e90c74c6c3de3e22131582380a7d14d43f2941a31385439cd6ddc469f628015e50bf286"
        );
        sha512Is(
            repeat("a", 1000),
            hex"67ba5535a46e3f86dbfbed8cbbaf0125c76ed549ff8b0b9e03e0c88cf90fa634fa7b12b47d77b694de488ace8d9a65967dc96df599727d3292a8d9d447709c97"
        );
    }

    function sha512Is(bytes memory message, bytes memory digest) private pure {
        (bytes32 hi, bytes32 lo) = HashToField.sha512(message);
        assertEq(abi.encodePacked(hi, lo), digest);
    }
}
