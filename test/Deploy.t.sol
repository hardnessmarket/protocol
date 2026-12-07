// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {DeployMarket, DeployRegistry, DeploymentScript} from "../script/Deploy.s.sol";
import {Chains} from "../src/Chains.sol";
import {Curves} from "../src/Curves.sol";
import {HardnessMarket} from "../src/HardnessMarket.sol";
import {PublicBreakRegistry} from "../src/PublicBreakRegistry.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IPoolManager} from "@uniswap/v4-core/src/interfaces/IPoolManager.sol";
import {StateLibrary} from "@uniswap/v4-core/src/libraries/StateLibrary.sol";
import {Currency} from "@uniswap/v4-core/src/types/Currency.sol";

contract DeployTest is Test {
    bytes internal constant FACTORY_RUNTIME =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";
    uint64 internal constant DEADLINE = 2_000_000;
    uint24 internal constant PRICE_MICROS = 250_000;

    DeployMarket internal marketScript;
    DeployRegistry internal registryScript;

    function setUp() public {
        marketScript = new DeployMarket();
        registryScript = new DeployRegistry();
        vm.etch(marketScript.FACTORY(), FACTORY_RUNTIME);
        vm.warp(DEADLINE - 1 days);
        vm.roll(1000);
        vm.setBlockhash(744, keccak256("deploy seed"));
    }

    function testDeployMainnet() public {
        _deploy(Chains.MAINNET, Curves.Id.Secp256k1);
    }

    function testDeploySepoliaAndLinkMarket() public {
        (HardnessMarket anchor, PublicBreakRegistry registry) = _deploy(Chains.SEPOLIA, Curves.Id.Bls12G2);
        HardnessMarket linked = marketScript.run(
            Chains.SEPOLIA, DEADLINE + 1 days, uint8(anchor.curve()), PRICE_MICROS, registry, address(anchor), 0
        );
        assertEq(linked.anchor(), address(anchor));
        assertEq(linked.seed(), anchor.seed());
        assertEq(abi.encode(linked.challengePoint()), abi.encode(anchor.challengePoint()));
    }

    function testRejectWrongChain() public {
        vm.chainId(Chains.MAINNET);
        bytes memory errorData =
            abi.encodeWithSelector(DeploymentScript.WrongChain.selector, Chains.SEPOLIA, Chains.MAINNET);
        vm.expectRevert(errorData);
        registryScript.run(Chains.SEPOLIA);
        vm.expectRevert(errorData);
        marketScript.run(Chains.SEPOLIA, DEADLINE, 0, PRICE_MICROS, PublicBreakRegistry(address(0)), address(0), 0);
    }

    function testRejectInvalidInputs() public {
        _installDependencies(Chains.MAINNET);
        PublicBreakRegistry registry = registryScript.run(Chains.MAINNET);
        vm.expectRevert(DeployMarket.InvalidDeadline.selector);
        marketScript.run(Chains.MAINNET, uint64(block.timestamp), 0, PRICE_MICROS, registry, address(0), 0);
        vm.expectRevert(DeployMarket.InvalidCurve.selector);
        marketScript.run(Chains.MAINNET, DEADLINE, 6, PRICE_MICROS, registry, address(0), 0);
        vm.expectRevert(DeployMarket.InvalidOpeningPrice.selector);
        marketScript.run(Chains.MAINNET, DEADLINE, 0, 0, registry, address(0), 0);
        vm.expectRevert(DeployMarket.InvalidOpeningPrice.selector);
        marketScript.run(Chains.MAINNET, DEADLINE, 0, 1_000_000, registry, address(0), 0);
        vm.expectRevert(abi.encodeWithSelector(DeployMarket.InvalidRegistry.selector, address(this)));
        marketScript.run(Chains.MAINNET, DEADLINE, 0, PRICE_MICROS, PublicBreakRegistry(address(this)), address(0), 0);
        vm.etch(marketScript.FACTORY(), hex"00");
        vm.expectRevert(DeployMarket.InvalidFactory.selector);
        marketScript.run(Chains.MAINNET, DEADLINE, 0, PRICE_MICROS, registry, address(0), 0);
    }

    function testRejectDuplicateDeployment() public {
        (HardnessMarket market, PublicBreakRegistry registry) = _deploy(Chains.MAINNET, Curves.Id.Secp256k1);
        vm.expectRevert(abi.encodeWithSelector(DeployMarket.MarketAddressOccupied.selector, address(market)));
        marketScript.run(Chains.MAINNET, DEADLINE, 0, PRICE_MICROS, registry, address(0), 0);
    }

    function _installDependencies(uint256 chainId) private {
        vm.chainId(chainId);
        (IERC20 usdc, IPoolManager manager) = Chains.addresses(chainId);
        deployCodeTo("HardnessMarket.t.sol:MockDollar", address(usdc));
        deployCodeTo("PoolManager", abi.encode(address(this)), address(manager));
    }

    function _deploy(uint256 chainId, Curves.Id curve)
        private
        returns (HardnessMarket market, PublicBreakRegistry registry)
    {
        _installDependencies(chainId);
        registry = registryScript.run(chainId);
        market = marketScript.run(chainId, DEADLINE, uint8(curve), PRICE_MICROS, registry, address(0), 0);
        (IERC20 usdc, IPoolManager manager) = Chains.addresses(chainId);
        assertEq(uint160(address(market)) & 0x3fff, 0x2a80);
        assertEq(address(market.anchor()), address(market));
        assertEq(address(market.publicBreakRegistry()), address(registry));
        assertEq(market.deadline(), DEADLINE);
        assertEq(uint8(market.curve()), uint8(curve));
        assertEq(Currency.unwrap(market.poolKey().currency0), address(market.yes()));
        assertEq(Currency.unwrap(market.poolKey().currency1), address(usdc));
        (uint160 sqrtPriceX96,, uint24 protocolFee, uint24 lpFee) =
            StateLibrary.getSlot0(manager, market.poolKey().toId());
        assertEq(sqrtPriceX96, 1 << 95); // sqrt(0.25) * 2^96
        assertEq(protocolFee, 0);
        assertEq(lpFee, 0);
    }
}
