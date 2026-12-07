// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Script, console2} from "forge-std/Script.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {IPoolManager} from "@uniswap/v4-core/src/interfaces/IPoolManager.sol";
import {Hooks} from "@uniswap/v4-core/src/libraries/Hooks.sol";
import {StateLibrary} from "@uniswap/v4-core/src/libraries/StateLibrary.sol";
import {Chains} from "../src/Chains.sol";
import {Curves} from "../src/Curves.sol";
import {HardnessMarket} from "../src/HardnessMarket.sol";
import {PublicBreakRegistry} from "../src/PublicBreakRegistry.sol";

/// @dev For Etherscan source verification, run with Forge's `--broadcast --verify --verifier etherscan`.
/// Forge submits verification after mining; the Solidity script only prepares the deployment transactions.
abstract contract DeploymentScript is Script {
    error WrongChain(uint256 expected, uint256 actual);

    function _checkChain(uint256 chainId) internal view returns (IERC20 usdc, IPoolManager manager) {
        if (block.chainid != chainId) revert WrongChain(chainId, block.chainid);
        return Chains.addresses(chainId);
    }
}

contract DeployRegistry is DeploymentScript {
    function run(uint256 chainId) external returns (PublicBreakRegistry registry) {
        _checkChain(chainId);
        vm.broadcast();
        registry = new PublicBreakRegistry();
        console2.log("PublicBreakRegistry", address(registry));
    }
}

contract DeployMarket is DeploymentScript {
    // Arachnid's deterministic deployment proxy accepts salt || init code and returns 20 raw address bytes.
    address public constant FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes32 internal constant FACTORY_CODE_HASH = keccak256(
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
    );
    uint256 internal constant PRICE_UNIT = 1_000_000;
    uint256 internal constant MAX_ATTEMPTS = 1_000_000;

    error InvalidDeadline();
    error InvalidCurve();
    error InvalidOpeningPrice();
    error InvalidRegistry(address registry);
    error MissingPoolDependencies();
    error InvalidFactory();
    error SaltNotFound();
    error MarketAddressOccupied(address market);
    error UnexpectedDeployment();

    /// @param priceMicros USDC per YES in millionths, strictly between 0 and 1_000_000.
    /// @param anchor Zero for a new challenge, or an existing market that owns the challenge.
    /// @param saltStart Set to zero normally; use a different starting value for another identical deployment.
    function run(
        uint256 chainId,
        uint64 deadline,
        uint8 curveId,
        uint24 priceMicros,
        PublicBreakRegistry registry,
        address anchor,
        uint256 saltStart
    ) external returns (HardnessMarket market) {
        (IERC20 usdc, IPoolManager manager) = _checkChain(chainId);
        if (deadline <= block.timestamp) revert InvalidDeadline();
        if (curveId > uint8(type(Curves.Id).max)) revert InvalidCurve();
        if (priceMicros == 0 || priceMicros >= PRICE_UNIT) revert InvalidOpeningPrice();
        if (address(usdc).code.length == 0 || address(manager).code.length == 0) revert MissingPoolDependencies();
        if (IERC20Metadata(address(usdc)).decimals() != 6) revert MissingPoolDependencies();
        if (FACTORY.codehash != FACTORY_CODE_HASH) revert InvalidFactory();
        if (address(registry).codehash != keccak256(vm.getDeployedCode("PublicBreakRegistry.sol:PublicBreakRegistry")))
        {
            revert InvalidRegistry(address(registry));
        }

        // Assume YES sorts first; search for an address where its predicted YES token actually does.
        // Fixing the ordering assumption lets us hash the init code just once.
        uint160 sqrtPriceX96 = uint160(Math.sqrt(Math.mulDiv(1 << 192, priceMicros, PRICE_UNIT)));
        bytes memory initCode = abi.encodePacked(
            vm.getCode("HardnessMarket.sol:HardnessMarket"),
            abi.encode(chainId, deadline, sqrtPriceX96, Curves.Id(curveId), anchor, registry)
        );
        (bytes32 salt, address predicted, address predictedYes) = _mine(keccak256(initCode), address(usdc), saltStart);
        if (predicted.code.length != 0 || vm.getNonce(predicted) != 0) revert MarketAddressOccupied(predicted);

        vm.broadcast();
        (bool ok, bytes memory out) = FACTORY.call(abi.encodePacked(salt, initCode));
        if (!ok) {
            assembly ("memory-safe") { revert(add(out, 32), mload(out)) }
        }
        if (out.length != 20 || address(bytes20(out)) != predicted || predicted.code.length == 0) {
            revert UnexpectedDeployment();
        }
        market = HardnessMarket(predicted);
        (uint160 actualPrice,, uint24 protocolFee, uint24 lpFee) =
            StateLibrary.getSlot0(manager, market.poolKey().toId());
        if (address(market.yes()) != predictedYes || actualPrice != sqrtPriceX96 || protocolFee != 0 || lpFee != 0) {
            revert UnexpectedDeployment();
        }

        console2.log("HardnessMarket", predicted);
        console2.log("YES", predictedYes);
        console2.log("NO", address(market.no()));
        console2.log("Pool ID");
        console2.logBytes32(keccak256(abi.encode(market.poolKey())));
        console2.log("Opening sqrtPriceX96", sqrtPriceX96);
        console2.log("CREATE2 salt", uint256(salt));
    }

    function _mine(bytes32 initCodeHash, address usdc, uint256 saltStart)
        private
        pure
        returns (bytes32 salt, address predicted, address predictedYes)
    {
        uint160 flags = Hooks.BEFORE_INITIALIZE_FLAG | Hooks.BEFORE_ADD_LIQUIDITY_FLAG
            | Hooks.BEFORE_REMOVE_LIQUIDITY_FLAG | Hooks.BEFORE_SWAP_FLAG;
        bytes memory preimage = abi.encodePacked(bytes1(0xff), FACTORY, bytes32(0), initCodeHash);
        for (uint256 i; i < MAX_ATTEMPTS; ++i) {
            unchecked {
                salt = bytes32(saltStart + i);
            }
            assembly ("memory-safe") { mstore(add(preimage, 53), salt) }
            predicted = address(uint160(uint256(keccak256(preimage))));
            if ((uint160(predicted) & Hooks.ALL_HOOK_MASK) != flags) continue;
            // RLP([market, 1]): the first CREATE in the market constructor deploys YES.
            predictedYes = address(uint160(uint256(keccak256(abi.encodePacked(hex"d694", predicted, hex"01")))));
            if (predictedYes < usdc) return (salt, predicted, predictedYes);
        }
        revert SaltNotFound();
    }
}
