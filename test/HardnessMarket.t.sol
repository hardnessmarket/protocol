// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;
import {Vm} from "forge-std/Vm.sol";
import {Test} from "forge-std/Test.sol";
import {HardnessMarket} from "../src/HardnessMarket.sol";
import {PublicBreakRegistry} from "../src/PublicBreakRegistry.sol";
import {Curves} from "../src/Curves.sol";
import {Chains} from "../src/Chains.sol";
import {IPoolManager} from "@uniswap/v4-core/src/interfaces/IPoolManager.sol";
import {Bls12G1} from "../src/curves/Bls12G1.sol";
import {Edwards25519} from "../src/curves/Edwards25519.sol";
import {Secp256k1} from "../src/curves/Secp256k1.sol";
import {Weierstrass} from "../src/curves/Weierstrass.sol";
import {PoolManager} from "@uniswap/v4-core/src/PoolManager.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SwapParams} from "@uniswap/v4-core/src/types/PoolOperation.sol";
import {Currency} from "@uniswap/v4-core/src/types/Currency.sol";
import {PoolKey} from "@uniswap/v4-core/src/types/PoolKey.sol";
import {StateLibrary} from "@uniswap/v4-core/src/libraries/StateLibrary.sol";
import {SafeCast} from "@uniswap/v4-core/src/libraries/SafeCast.sol";
import {ModifyLiquidityParams} from "@uniswap/v4-core/src/types/PoolOperation.sol";

contract MockDollar is ERC20 {
    constructor() ERC20("USD", "USD") {}

    function mint(address who, uint256 amount) external {
        _mint(who, amount);
    }

    function decimals() public pure override returns (uint8) {
        return 6;
    }
}

// Only this fixture substitutes a known challenge. It runs the real scalar verifier.
contract KnownKeyMarket is HardnessMarket {
    constructor(
        uint256 network,
        uint64 tradingEnd,
        uint160 price,
        Curves.Id curve_,
        address anchor_,
        PublicBreakRegistry registry
    ) HardnessMarket(network, tradingEnd, price, curve_, anchor_, registry) {}

    function _matches(uint256 scalar) internal view override returns (bool) {
        return Curves.matches(curve, scalar, Curves.generator(curve));
    }
}

/// @dev Challenge is -G, so the opening scalar is n - 1 and the verifier runs a full-width G1MSM.
contract FullWidthMarket is HardnessMarket {
    constructor(
        uint256 network,
        uint64 tradingEnd,
        uint160 price,
        Curves.Id curve_,
        address anchor_,
        PublicBreakRegistry registry
    ) HardnessMarket(network, tradingEnd, price, curve_, anchor_, registry) {}

    function _matches(uint256 scalar) internal view override returns (bool) {
        return Curves.matches(curve, scalar, Curves.negGenerator(curve));
    }
}

contract MarketTest is Test {
    HardnessMarket market;
    PublicBreakRegistry registry;
    MockDollar usd = MockDollar(0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48);
    address constant RECIPIENT = address(0xbeef);
    uint64 constant END = 200000;
    address constant MANAGER = 0x000000000004444c5dc75cB358380D2e3dE08A90;
    uint64 constant START = 10000;
    uint128 constant UNIT = 1e6;

    function setUp() public {
        vm.chainId(1);
        vm.roll(START);
        vm.warp(100000);
        vm.setBlockhash(START - 256, keccak256("seed"));
        deployCodeTo("MockDollar", address(usd));
        deployCodeTo("PoolManager", abi.encode(address(this)), MANAGER);
        registry = PublicBreakRegistry(deployCode("PublicBreakRegistry"));
        address target = address(uint160(0x10000000 | 0x2a80));
        // raw price = 1 for initialization. Move into the interior of (0,1)
        // using a SellYes swap in the SellNo test.
        deployCodeTo("KnownKeyMarket", creationArgs(Curves.Id.Secp256k1), target);
        market = HardnessMarket(target);
        usd.mint(address(this), 1_000_000 * UNIT);
        usd.approve(target, type(uint256).max);
        market.split(300_000 * UNIT);
        market.yes().approve(target, type(uint256).max);
        market.liquidity(-20000, 20000, 100_000 * int128(UNIT), type(int128).min, type(int128).min);
    }

    function testBuyYesPullsFromCallerAndPaysRecipient() public {
        uint256 cash = usd.balanceOf(address(this));
        uint256 shares = market.swap(HardnessMarket.Side.BuyYes, UNIT, 1, RECIPIENT);
        assertGt(shares, 0);
        assertEq(cash - usd.balanceOf(address(this)), UNIT);
        assertEq(market.yes().balanceOf(RECIPIENT), shares);
    }

    function testSellYesAndBuyNo() public {
        uint256 shares = market.yes().balanceOf(address(this));
        uint256 out = market.swap(HardnessMarket.Side.SellYes, UNIT, 1, RECIPIENT);
        assertEq(shares - market.yes().balanceOf(address(this)), UNIT);
        assertEq(usd.balanceOf(RECIPIENT), out);
        uint256 cash = usd.balanceOf(address(this));
        uint256 rebate = market.swap(HardnessMarket.Side.BuyNo, UNIT, 1, RECIPIENT);
        assertEq(cash - usd.balanceOf(address(this)), UNIT);
        assertEq(usd.balanceOf(RECIPIENT), out + rebate);
        assertEq(market.no().balanceOf(RECIPIENT), UNIT);
    }

    function testSellNo() public {
        // Lower the price of YES so buying one YES to merge costs less than a dollar.
        market.swap(HardnessMarket.Side.SellYes, 1000 * UNIT, 0, RECIPIENT);
        uint256 beforeBalance = usd.balanceOf(RECIPIENT);
        uint256 shares = market.no().balanceOf(address(this));
        market.no().approve(address(market), UNIT);
        uint256 out = market.swap(HardnessMarket.Side.SellNo, UNIT, 1, RECIPIENT);
        assertEq(shares - market.no().balanceOf(address(this)), UNIT);
        assertGt(out, 0);
        assertEq(usd.balanceOf(RECIPIENT), beforeBalance + out);
    }

    function testBuyNoMinimumRebateRevertsAtomically() public {
        uint256 cash = usd.balanceOf(address(this));
        uint256 backing = usd.balanceOf(address(market));
        uint256 supply = market.no().totalSupply();
        vm.expectRevert(HardnessMarket.PriceLimit.selector);
        market.swap(HardnessMarket.Side.BuyNo, UNIT, type(uint128).max, RECIPIENT);
        assertEq(usd.balanceOf(address(this)), cash);
        assertEq(usd.balanceOf(address(market)), backing);
        assertEq(market.no().totalSupply(), supply);
        assertEq(market.yes().totalSupply(), supply);
        assertEq(usd.balanceOf(RECIPIENT), 0);
        assertEq(market.no().balanceOf(RECIPIENT), 0);
    }

    function testInvalidScalarLeavesChallengeUnsolved() public {
        vm.expectRevert(HardnessMarket.InvalidOpening.selector);
        market.submitProof(2);
        assertEq(market.challengeSolvedAt(), 0);
        assertTrue(market.trading());
    }

    function testTradeBeforeProofCanRedeemImmediately() public {
        uint256 shares = market.swap(HardnessMarket.Side.BuyYes, UNIT, 1, RECIPIENT);
        vm.warp(END);
        vm.expectEmit(false, false, false, true, address(market));
        emit HardnessMarket.ChallengeSolved(END, 1);
        vm.prank(address(0xc0b1));
        market.submitProof(1);
        assertEq(market.challengeSolvedAt(), END);
        assertFalse(market.trading());
        assertTrue(market.resolved());
        vm.prank(RECIPIENT);
        market.redeem(shares);
        assertEq(usd.balanceOf(RECIPIENT), shares);
    }

    function testNoRedeemsImmediatelyAfterDeadline() public {
        vm.warp(END);
        vm.expectRevert(HardnessMarket.Closed.selector);
        market.redeem(UNIT);
        vm.warp(block.timestamp + 1);
        uint256 bal = usd.balanceOf(address(this));
        market.redeem(UNIT);
        assertEq(usd.balanceOf(address(this)), bal + UNIT);
        market.liquidity(-20000, 20000, -100_000 * int128(UNIT), 0, 0);
    }

    function testLiquidityProvidersCanUseTheSameRangeIndependently() public {
        address alice = makeAddr("alice");
        address bob = makeAddr("bob");
        int128 added = 1000 * int128(UNIT);
        _fundLP(alice);
        _fundLP(bob);

        uint256 aliceCash = usd.balanceOf(alice);
        uint256 aliceYes = market.yes().balanceOf(alice);
        vm.prank(alice);
        market.liquidity(-20000, 20000, added, -added, -added);
        assertLt(usd.balanceOf(alice), aliceCash);
        assertLt(market.yes().balanceOf(alice), aliceYes);
        assertEq(_positionLiquidity(alice), uint128(added));
        assertEq(_positionLiquidity(bob), 0);

        // Even with ample liquidity in the range, Bob can't withdraw an unowned position.
        vm.prank(bob);
        vm.expectRevert(SafeCast.SafeCastOverflow.selector);
        market.liquidity(-20000, 20000, -1, 0, 0);
        vm.prank(bob);
        market.liquidity(-20000, 20000, added, -added, -added);
        assertEq(_positionLiquidity(bob), uint128(added));

        vm.prank(bob);
        vm.expectRevert(SafeCast.SafeCastOverflow.selector);
        market.liquidity(-20000, 20000, -added - 1, 0, 0);
        aliceCash = usd.balanceOf(alice);
        aliceYes = market.yes().balanceOf(alice);
        uint256 bobCash = usd.balanceOf(bob);
        uint256 bobYes = market.yes().balanceOf(bob);
        vm.prank(bob);
        market.liquidity(-20000, 20000, -added, 1, 1);
        assertTrue(market.trading());
        assertGt(usd.balanceOf(bob), bobCash);
        assertGt(market.yes().balanceOf(bob), bobYes);
        assertEq(usd.balanceOf(alice), aliceCash);
        assertEq(market.yes().balanceOf(alice), aliceYes);
        assertEq(_positionLiquidity(alice), uint128(added));
        assertEq(_positionLiquidity(bob), 0);

        market.submitProof(1);
        vm.prank(alice);
        vm.expectRevert(HardnessMarket.Closed.selector);
        market.liquidity(-20000, 20000, 1, -added, -added);
        vm.prank(alice);
        market.liquidity(-20000, 20000, -added, 1, 1);
        assertEq(_positionLiquidity(alice), 0);
    }

    function testLiquiditySlippageFailureLeavesPositionAndBalancesUnchanged() public {
        address lp = makeAddr("lp");
        _fundLP(lp);
        int128 added = 1000 * int128(UNIT);
        uint256 cash = usd.balanceOf(lp);
        uint256 shares = market.yes().balanceOf(lp);
        vm.startPrank(lp);
        vm.expectRevert(HardnessMarket.PriceLimit.selector);
        market.liquidity(-20000, 20000, added, 0, 0);
        assertEq(_positionLiquidity(lp), 0);
        assertEq(usd.balanceOf(lp), cash);
        assertEq(market.yes().balanceOf(lp), shares);

        market.liquidity(-20000, 20000, added, -added, -added);
        cash = usd.balanceOf(lp);
        shares = market.yes().balanceOf(lp);
        vm.expectRevert(HardnessMarket.PriceLimit.selector);
        market.liquidity(-20000, 20000, -added, type(int128).max, 0);
        assertEq(_positionLiquidity(lp), uint128(added));
        assertEq(usd.balanceOf(lp), cash);
        assertEq(market.yes().balanceOf(lp), shares);
        vm.stopPrank();
    }

    function testLiquidityRejectsZeroChangeAndAdditionsAfterDeadline() public {
        vm.expectRevert(HardnessMarket.ZeroLiquidityChange.selector);
        market.liquidity(-20000, 20000, 0, 0, 0);
        vm.warp(END + 1);
        vm.expectRevert(HardnessMarket.Closed.selector);
        market.liquidity(-20000, 20000, 1, -1, -1);
    }

    function _fundLP(address lp) private {
        usd.mint(lp, 3000 * UNIT);
        vm.startPrank(lp);
        usd.approve(address(market), type(uint256).max);
        market.split(1000 * UNIT);
        market.yes().approve(address(market), type(uint256).max);
        vm.stopPrank();
    }

    function _positionLiquidity(address lp) private view returns (uint128 liquidity) {
        (liquidity,,) = StateLibrary.getPositionInfo(
            market.MANAGER(), market.poolKey().toId(), address(market), -20000, 20000, bytes32(uint256(uint160(lp)))
        );
    }

    function testPublicBreakSettlesAllMatchingMarketsAtDeadlineWithoutLocalReveal() public {
        (, HardnessMarket linked) = _linkedPair(END, END + 1, 0xd);
        address other = address(0xb0002a80);
        deployCodeTo("HardnessMarket", creationArgs(Curves.Id.P256), other);
        usd.approve(address(linked), UNIT);
        linked.split(UNIT);

        vm.warp(END);
        assertTrue(market.trading());
        _simulatePublicBreak(Curves.Id.Secp256k1);
        assertFalse(market.trading());
        assertFalse(linked.trading());
        assertTrue(HardnessMarket(other).trading());
        assertFalse(HardnessMarket(other).yesWins());
        assertTrue(market.resolved());
        assertTrue(market.yesWins());
        assertEq(market.challengeSolvedAt(), 0);

        vm.expectRevert(HardnessMarket.Closed.selector);
        market.swap(HardnessMarket.Side.BuyYes, UNIT, 0, RECIPIENT);
        vm.expectRevert(HardnessMarket.Closed.selector);
        market.split(UNIT);
        vm.expectRevert(HardnessMarket.Closed.selector);
        market.liquidity(-20000, 20000, 1, 0, 0);
        market.liquidity(-20000, 20000, -100_000 * int128(UNIT), 0, 0);

        uint256 cash = usd.balanceOf(address(this));
        uint256 noBalance = market.no().balanceOf(address(this));
        market.redeem(UNIT);
        assertEq(usd.balanceOf(address(this)), cash + UNIT);
        assertEq(market.no().balanceOf(address(this)), noBalance);

        // The independent market and the linked pair never need local sync calls.
        vm.warp(linked.deadline() + 1);
        assertTrue(linked.resolved());
        assertTrue(linked.yesWins());
        linked.redeem(UNIT);
        assertEq(linked.yes().balanceOf(address(this)), 0);
        assertEq(linked.no().balanceOf(address(this)), UNIT);
    }

    function testRegistrySubmissionEnablesYesRedemption() public {
        Curves.Id group = Curves.Id.Bls12G1;
        HardnessMarket g1Market = HardnessMarket(address(0xa0002a80));
        deployCodeTo("HardnessMarket", creationArgs(group), address(g1Market));
        usd.approve(address(g1Market), UNIT);
        g1Market.split(UNIT);

        // Substitute the hash output only. The registry verifies the scalar and stores a real record.
        Curves.Point memory g = Curves.generator(group);
        vm.mockCall(address(0x0b), "", abi.encode(g.xHi, g.xLo, g.yHi, g.yLo));
        vm.prank(RECIPIENT);
        registry.submit(group, "public transcript", "external DST", 1);
        vm.clearMockedCalls();

        assertEq(registry.firstBreakAt(group), block.timestamp);
        assertFalse(g1Market.trading());
        assertTrue(g1Market.yesWins());
        g1Market.redeem(UNIT);
        assertEq(g1Market.yes().balanceOf(address(this)), 0);
        assertEq(g1Market.no().balanceOf(address(this)), UNIT);
        assertTrue(market.trading());
    }

    function testPublicBreakAfterDeadlineDoesNotFlipNoAndStillCountsForLaterMarket() public {
        (, HardnessMarket later) = _linkedPair(END, END + 1 days, 0xd);
        vm.warp(END + 1);
        _simulatePublicBreak(Curves.Id.Secp256k1);
        assertFalse(market.yesWins());
        assertTrue(market.resolved());
        assertTrue(later.yesWins());
        assertTrue(later.resolved());

        uint256 noBalance = market.no().balanceOf(address(this));
        market.redeem(UNIT);
        assertEq(market.no().balanceOf(address(this)), noBalance - UNIT);
    }

    function testFuzzEitherProofOrderSettlesYes(bool publicFirst) public {
        vm.warp(END - 1);
        if (publicFirst) _simulatePublicBreak(Curves.Id.Secp256k1);
        else market.submitProof(1);
        assertTrue(market.yesWins());

        vm.warp(END);
        if (publicFirst) market.submitProof(1);
        else _simulatePublicBreak(Curves.Id.Secp256k1);
        assertTrue(market.yesWins());
        assertTrue(market.resolved());
        assertEq(market.challengeSolvedAt(), publicFirst ? END : END - 1);
    }

    function testCannotOpenMarketAfterPublicBreak() public {
        _simulatePublicBreak(Curves.Id.Secp256k1);
        _expectInvalidDeployment(address(0), registry);
    }

    function testRejectsMissingRegistry() public {
        _expectInvalidDeployment(address(0), PublicBreakRegistry(address(0)));
    }

    function testRejectsDifferentRegistryForLinkedMarket() public {
        _expectInvalidDeployment(address(market), PublicBreakRegistry(deployCode("PublicBreakRegistry")));
    }

    function _expectInvalidDeployment(address root, PublicBreakRegistry candidate) private {
        // Run the real constructor at an address with the required hook flags.
        address where = address(0xa0002a80);
        vm.etch(
            where,
            abi.encodePacked(
                vm.getCode("HardnessMarket"),
                abi.encode(uint256(1), END, uint160(1 << 96), Curves.Id.Secp256k1, root, candidate)
            )
        );
        vm.expectRevert(HardnessMarket.InvalidConfiguration.selector);
        (bool ok,) = where.call("");
        assertTrue(ok); // expectRevert consumes the revert from a low-level call.
    }

    function _simulatePublicBreak(Curves.Id id) private {
        // The registry tests cover verification; here substitute only the first recorded timestamp.
        vm.mockCall(address(registry), abi.encodeCall(registry.firstBreakAt, (id)), abi.encode(block.timestamp));
    }

    function testDirectPoolAccessDenied() public {
        _assertDirectPoolAccessDenied(0); // swap
        _assertDirectPoolAccessDenied(1); // add liquidity
        _assertDirectPoolAccessDenied(-1); // remove liquidity
    }

    function _assertDirectPoolAccessDenied(int128 change) private {
        bytes memory action = abi.encode(market.poolKey(), change);
        (bool ok, bytes memory reason) = MANAGER.call(abi.encodeCall(PoolManager.unlock, (action)));
        assertFalse(ok);
        assertEq(bytes4(reason), bytes4(keccak256("WrappedError(address,bytes4,bytes,bytes)")));
    }

    function unlockCallback(bytes calldata raw) external returns (bytes memory) {
        (PoolKey memory key, int128 change) = abi.decode(raw, (PoolKey, int128));
        if (change == 0) {
            PoolManager(MANAGER).swap(key, SwapParams(true, -1000, uint160(1 << 92)), "");
        } else {
            PoolManager(MANAGER).modifyLiquidity(key, ModifyLiquidityParams(-20000, 20000, change, 0), "");
        }
        return "";
    }

    function testDirectionalFeeRejectsOnlyAffectedSwaps() public {
        PoolManager manager = PoolManager(MANAGER);
        manager.setProtocolFeeController(address(this));
        manager.setProtocolFee(market.poolKey(), _directionFee(HardnessMarket.Side.BuyYes, 100));

        uint256 cash = usd.balanceOf(address(this));
        assertTrue(market.trading());
        vm.expectRevert(HardnessMarket.ProtocolFeeEnabled.selector);
        market.swap(HardnessMarket.Side.BuyYes, UNIT, 0, RECIPIENT);
        assertEq(usd.balanceOf(address(this)), cash);
        assertEq(market.yes().balanceOf(RECIPIENT), 0);

        uint256 sold = market.swap(HardnessMarket.Side.SellYes, UNIT, 1, RECIPIENT);
        assertEq(usd.balanceOf(RECIPIENT), sold);
    }

    /// @dev Lower 12 bits are the zeroForOne fee. BuyYes and SellNo share that direction when USDC sorts first.
    function _directionFee(HardnessMarket.Side side, uint16 pips) internal view returns (uint24) {
        bool buyYes = side == HardnessMarket.Side.BuyYes || side == HardnessMarket.Side.SellNo;
        bool zeroForOne = (Currency.unwrap(market.poolKey().currency0) == address(usd)) == buyYes;
        return zeroForOne ? pips : uint24(pips) << 12;
    }

    function testTestnetUsesItsOwnAddressesAndRejectsMismatchedNetwork() public {
        (IERC20 sepoliaUsdc, IPoolManager sepoliaManager) = Chains.addresses(Chains.SEPOLIA);
        assertTrue(address(sepoliaUsdc) != address(usd));
        assertTrue(address(sepoliaManager) != MANAGER);
        assertEq(address(market.USDC()), address(usd));
        assertEq(address(market.MANAGER()), MANAGER);
        // The network argument must match the executing chain (checked before anything else).
        vm.expectRevert(HardnessMarket.InvalidConfiguration.selector);
        new HardnessMarket(Chains.SEPOLIA, END, uint160(1 << 96), Curves.Id.Secp256k1, address(0), registry);
        vm.expectRevert(Chains.UnsupportedChain.selector);
        this.chainAddresses(5);
    }

    function chainAddresses(uint256 curveId) external pure returns (IERC20, IPoolManager) {
        return Chains.addresses(curveId);
    }

    function testFuzzScalar(uint256 scalar) public {
        scalar = bound(scalar, 1, Secp256k1.N - 1);
        Vm.Wallet memory wallet = vm.createWallet(scalar);
        assertTrue(
            Curves.matches(Curves.Id.Secp256k1, scalar, Curves.point(0, wallet.publicKeyX, 0, wallet.publicKeyY))
        );
        assertFalse(
            Curves.matches(
                Curves.Id.Secp256k1, scalar, Curves.point(0, wallet.publicKeyX, 0, Secp256k1.P - wallet.publicKeyY)
            )
        );
    }

    function testProductionCreate2Deployment() public {
        bytes memory init = abi.encodePacked(vm.getCode("HardnessMarket"), creationArgs(Curves.Id.Secp256k1));
        bytes32 codeHash = keccak256(init);
        bytes memory preimage = abi.encodePacked(bytes1(0xff), address(this), bytes32(0), codeHash);
        uint256 salt;
        address predicted;
        do {
            ++salt;
            assembly ("memory-safe") { mstore(add(preimage, 53), salt) }
            predicted = address(uint160(uint256(keccak256(preimage))));
        } while ((uint160(predicted) & 0x3fff) != 0x2a80);
        address deployed;
        assembly ("memory-safe") { deployed := create2(0, add(init, 32), mload(init), salt) }
        assertEq(deployed, predicted);
        HardnessMarket actual = HardnessMarket(deployed);
        assertEq(actual.seed(), blockhash(block.number - 256));
        assertEq(actual.anchor(), deployed);
        assertDistinct(actual, market);
        Curves.Point memory derived = Curves.derive(actual.curve(), challengeDomain(actual));
        assertEq(derived.xLo, actual.challengeX());
        assertEq(derived.yLo, actual.challengeY());
        vm.expectRevert(HardnessMarket.InvalidOpening.selector);
        actual.submitProof(1);
    }

    function testProofClosesSwapsWithoutTakingInput() public {
        market.submitProof(1);
        uint256 cash = usd.balanceOf(address(this));
        vm.expectRevert(HardnessMarket.Closed.selector);
        market.swap(HardnessMarket.Side.BuyYes, UNIT, 0, RECIPIENT);
        assertEq(usd.balanceOf(address(this)), cash);
        assertEq(market.yes().balanceOf(RECIPIENT), 0);
    }

    function testFuzzCompleteSetBackingAfterTrades(uint32 sellAmount, uint32 buyAmount, bool broken) public {
        market.liquidity(-100, 100, 100_000 * int128(UNIT), type(int128).min, type(int128).min);
        market.swap(HardnessMarket.Side.SellYes, uint128(bound(sellAmount, 100, 10_000 * UNIT)), 1, RECIPIENT);
        market.swap(HardnessMarket.Side.BuyNo, uint128(bound(buyAmount, 100, 10_000 * UNIT)), 1, RECIPIENT);
        assertEq(market.yes().totalSupply(), market.no().totalSupply());
        assertEq(usd.balanceOf(address(market)), market.yes().totalSupply());
        if (broken) {
            market.submitProof(1);
        } else {
            vm.warp(END + 1);
        }
        market.liquidity(-100, 100, -100_000 * int128(UNIT), 0, 0);
        market.liquidity(-20000, 20000, -100_000 * int128(UNIT), 0, 0);
        IERC20 winner = broken ? IERC20(market.yes()) : IERC20(market.no());
        uint256 amount = winner.balanceOf(RECIPIENT);
        vm.prank(RECIPIENT);
        market.redeem(amount);
        market.redeem(winner.balanceOf(address(this)));
        assertEq(usd.balanceOf(address(market)), winner.totalSupply());
    }

    function testDerivationAndScalarVectors() public view {
        assertEq(uint8(market.curve()), uint8(Curves.Id.Secp256k1));
        assertEq(market.anchor(), address(market));
        Curves.Point memory derived = Curves.derive(market.curve(), challengeDomain(market));
        assertEq(derived.xHi, 0);
        assertEq(derived.yHi, 0);
        assertEq(derived.xLo, market.challengeX());
        assertEq(derived.yLo, market.challengeY());
        assertEq(market.challengeXHi(), 0);
        assertEq(market.challengeYHi(), 0);
        (Curves.Point memory hashed, bool identity) = Curves.hashToCurve(
            market.curve(), abi.encodePacked(challengeDomain(market), uint256(0)), Curves.marketDST(market.curve())
        );
        assertFalse(identity);
        assertEq(derived.xLo, hashed.xLo);
        assertEq(derived.yLo, hashed.yLo);
        assertEq(
            mulmod(derived.yLo, derived.yLo, Secp256k1.P),
            addmod(mulmod(mulmod(derived.xLo, derived.xLo, Secp256k1.P), derived.xLo, Secp256k1.P), 7, Secp256k1.P)
        );
        assertFalse(Curves.matches(market.curve(), 0, derived));
        assertFalse(Curves.matches(market.curve(), Secp256k1.N, derived));
        assertTrue(Curves.matches(market.curve(), Secp256k1.N - 1, Curves.negGenerator(market.curve())));
        assertFalse(Curves.matches(market.curve(), 1, Curves.negGenerator(market.curve())));
    }

    function creationArgs(Curves.Id curveId) internal view returns (bytes memory) {
        return creationArgs(curveId, END, address(0));
    }

    function creationArgs(Curves.Id curveId, uint64 tradingEnd, address root) internal view returns (bytes memory) {
        return abi.encode(uint256(1), tradingEnd, uint160(1 << 96), curveId, root, registry);
    }

    function challengeDomain(HardnessMarket targetMarket) internal view returns (bytes32) {
        return keccak256(abi.encode("challenge", targetMarket.anchor(), targetMarket.curve(), targetMarket.seed()));
    }

    function assertDistinct(HardnessMarket first, HardnessMarket second) internal view {
        assertTrue(
            first.challengeXHi() != second.challengeXHi() || first.challengeX() != second.challengeX()
                || first.challengeYHi() != second.challengeYHi() || first.challengeY() != second.challengeY()
                || first.challengeXIm() != second.challengeXIm() || first.challengeYIm() != second.challengeYIm()
        );
    }

    function testSameBlockMarketsDoNotShareAChallenge() public {
        address other = address(uint160(0xc0000000 | 0x2a80));
        deployCodeTo("HardnessMarket", creationArgs(Curves.Id.Secp256k1), other);
        HardnessMarket second = HardnessMarket(other);
        assertEq(second.anchor(), other);
        assertEq(second.seed(), market.seed());
        assertEq(uint8(second.curve()), uint8(market.curve()));
        assertDistinct(second, market);
        market.submitProof(1);
        assertEq(market.challengeSolvedAt(), block.timestamp);
        assertEq(second.challengeSolvedAt(), 0);
        assertTrue(second.trading());
    }

    function _linkedPair(uint64 earlyEnd, uint64 lateEnd, uint32 tag)
        internal
        returns (HardnessMarket, HardnessMarket)
    {
        address root = address(uint160((uint256(tag) << 28) | 0x2a80));
        address later = address(uint160((uint256(tag + 1) << 28) | 0x2a80));
        deployCodeTo("KnownKeyMarket", creationArgs(Curves.Id.Secp256k1, earlyEnd, address(0)), root);
        deployCodeTo("KnownKeyMarket", creationArgs(Curves.Id.Secp256k1, lateEnd, root), later);
        return (HardnessMarket(root), HardnessMarket(later));
    }

    function testOneSubmissionResolvesAllLinkedMarkets() public {
        (HardnessMarket early, HardnessMarket late) = _linkedPair(END, END + 1 days, 0xd);
        assertEq(late.anchor(), address(early));
        assertEq(late.seed(), early.seed());
        assertEq(challengeDomain(late), challengeDomain(early));
        assertEq(late.challengeX(), early.challengeX());
        assertEq(late.challengeY(), early.challengeY());
        assertEq(late.challengeXHi(), early.challengeXHi());
        assertEq(late.challengeYHi(), early.challengeYHi());
        vm.expectRevert(HardnessMarket.OnlyAnchor.selector);
        late.submitProof(1);
        early.submitProof(1);
        uint256 solvedAt = early.challengeSolvedAt();
        assertEq(solvedAt, block.timestamp);
        assertEq(late.challengeSolvedAt(), solvedAt);
        assertFalse(early.trading());
        assertFalse(late.trading());
        assertTrue(early.yesWins());
        assertTrue(late.yesWins());
        assertTrue(early.resolved());
        assertTrue(late.resolved());

        vm.warp(END + 1);
        vm.expectRevert(HardnessMarket.ChallengeAlreadySolved.selector);
        early.submitProof(1);
        assertEq(late.challengeSolvedAt(), solvedAt);
        assertTrue(early.yesWins());
    }

    function testLateChallengeSubmissionDoesNotFlipEarlierNo() public {
        uint64 earlyEnd = 100_050;
        (HardnessMarket early, HardnessMarket late) = _linkedPair(earlyEnd, END, 0xf);
        usd.approve(address(early), type(uint256).max);
        usd.approve(address(late), type(uint256).max);
        early.split(UNIT);
        late.split(UNIT);
        vm.warp(earlyEnd + 1);
        assertTrue(early.resolved());
        early.redeem(UNIT / 2);
        early.submitProof(1);
        assertEq(late.challengeSolvedAt(), earlyEnd + 1);
        assertFalse(early.yesWins());
        assertTrue(late.yesWins());
        late.redeem(UNIT);
        early.redeem(UNIT / 2);
        assertEq(early.yes().balanceOf(address(this)), UNIT);
        assertEq(early.no().balanceOf(address(this)), 0);
        assertEq(late.yes().balanceOf(address(this)), 0);
        assertEq(late.no().balanceOf(address(this)), UNIT);
    }

    function testCannotLinkToSolvedChallenge() public {
        market.submitProof(1);
        _expectInvalidDeployment(address(market), registry);
    }

    function testP256KnownKeyOpensAndProductionPointRejectsIt() public {
        address known = address(uint160(0x20000000 | 0x2a80));
        address prod = address(uint160(0x30000000 | 0x2a80));
        deployCodeTo("KnownKeyMarket", creationArgs(Curves.Id.P256), known);
        deployCodeTo("HardnessMarket", creationArgs(Curves.Id.P256), prod);
        HardnessMarket p256 = HardnessMarket(known);
        HardnessMarket actual = HardnessMarket(prod);
        assertEq(uint8(p256.curve()), uint8(Curves.Id.P256));
        assertEq(uint8(actual.curve()), uint8(Curves.Id.P256));
        assertDistinct(p256, actual);
        assertTrue(p256.challengeX() != market.challengeX() || p256.challengeY() != market.challengeY());
        assertTrue(Weierstrass.onCurve(Curves.curve(Curves.Id.P256), p256.challengeX(), p256.challengeY()));
        assertTrue(Weierstrass.onCurve(Curves.curve(Curves.Id.P256), actual.challengeX(), actual.challengeY()));

        _assertKnownKeyOnly(p256, actual);
    }

    function testBls12KnownKeyOpens() public {
        address known = address(uint160(0x40000000 | 0x2a80));
        address prod = address(uint160(0x50000000 | 0x2a80));
        deployCodeTo("KnownKeyMarket", creationArgs(Curves.Id.Bls12G1), known);
        deployCodeTo("HardnessMarket", creationArgs(Curves.Id.Bls12G1), prod);
        HardnessMarket opened = HardnessMarket(known);
        HardnessMarket actual = HardnessMarket(prod);
        assertEq(uint8(opened.curve()), uint8(Curves.Id.Bls12G1));
        assertDistinct(opened, actual);
        assertTrue(opened.challengeXHi() != 0 || opened.challengeX() != market.challengeX());
        assertTrue(
            Curves.onCurve(
                Curves.Id.Bls12G1,
                Curves.point(opened.challengeXHi(), opened.challengeX(), opened.challengeYHi(), opened.challengeY())
            )
        );
        assertTrue(
            Curves.onCurve(
                Curves.Id.Bls12G1,
                Curves.point(actual.challengeXHi(), actual.challengeX(), actual.challengeYHi(), actual.challengeY())
            )
        );
        _assertKnownKeyOnly(opened, actual);
    }

    /// @dev Osaka transaction price of a production BLS deployment, including challenge derivation.
    function testBlsDeploymentFitsTransactionCap() public {
        bytes memory initcode = abi.encodePacked(vm.getCode("HardnessMarket"), creationArgs(Curves.Id.Bls12G1));
        address where = address(uint160(0xa0000000 | 0x2a80));
        vm.etch(where, initcode);
        uint256 gas = gasleft();
        (bool ok, bytes memory runtime) = where.call("");
        uint256 used = gas - gasleft();
        assertTrue(ok);
        vm.etch(where, runtime);
        uint256 words = (initcode.length + 31) / 32;
        // CREATE2 from the factory: 32,000, keccak of the init code, and the EIP-3860 initcode charge.
        uint256 create2 = 32_000 + 30 + 6 * words + 2 * words;
        uint256 total = transactionGas(initcode, used + create2 + 200 * runtime.length);
        assertLe(total, 16_777_216);
        HardnessMarket deployed = HardnessMarket(where);
        assertTrue(
            deployed.challengeXHi() != 0 || deployed.challengeX() != 0 || deployed.challengeYHi() != 0
                || deployed.challengeY() != 0
        );
    }

    /// @dev Osaka transaction price of submitProof with scalar n - 1.
    function testBlsFullWidthProofFitsTransactionCap() public {
        address where = address(uint160(0xb0000000 | 0x2a80));
        deployCodeTo("FullWidthMarket", creationArgs(Curves.Id.Bls12G1), where);
        HardnessMarket opened = HardnessMarket(where);
        uint256 scalar = Bls12G1.N - 1;
        bytes memory data = abi.encodeCall(HardnessMarket.submitProof, (scalar));
        uint256 gas = gasleft();
        (bool ok,) = where.call(data);
        uint256 used = gas - gasleft();
        assertTrue(ok);
        assertLe(transactionGas(data, used), 16_777_216);
        assertEq(opened.challengeSolvedAt(), block.timestamp);
    }

    /// @dev Intrinsic gas, standard calldata, and the EIP-7623 floor. The larger of the two prices is the transaction cost.
    function transactionGas(bytes memory payload, uint256 execution) internal pure returns (uint256) {
        uint256 zeros;
        uint256 length = payload.length;
        for (uint256 i; i < length; ++i) {
            if (payload[i] == 0) zeros++;
        }
        uint256 nonzeros = length - zeros;
        uint256 standard = 21_000 + nonzeros * 16 + zeros * 4 + execution;
        uint256 floor = 21_000 + (nonzeros * 4 + zeros) * 10;
        return standard > floor ? standard : floor;
    }

    function testBn254KnownKeyOpens() public {
        address known = address(uint160(0x60000000 | 0x2a80));
        address prod = address(uint160(0x70000000 | 0x2a80));
        deployCodeTo("KnownKeyMarket", creationArgs(Curves.Id.Bn254), known);
        deployCodeTo("HardnessMarket", creationArgs(Curves.Id.Bn254), prod);
        HardnessMarket opened = HardnessMarket(known);
        HardnessMarket actual = HardnessMarket(prod);
        assertEq(uint8(opened.curve()), uint8(Curves.Id.Bn254));
        assertEq(opened.challengeXHi(), 0);
        assertEq(opened.challengeYHi(), 0);
        assertEq(actual.challengeXHi(), 0);
        assertEq(actual.challengeYHi(), 0);
        assertDistinct(opened, actual);
        assertTrue(opened.challengeX() != market.challengeX() || opened.challengeY() != market.challengeY());
        assertTrue(Weierstrass.onCurve(Curves.curve(Curves.Id.Bn254), opened.challengeX(), opened.challengeY()));
        assertTrue(Weierstrass.onCurve(Curves.curve(Curves.Id.Bn254), actual.challengeX(), actual.challengeY()));
        _assertKnownKeyOnly(opened, actual);
    }

    function testEdwards25519KnownKeyOpens() public {
        address known = address(uint160(0x80000000 | 0x2a80));
        address prod = address(uint160(0x90000000 | 0x2a80));
        deployCodeTo("KnownKeyMarket", creationArgs(Curves.Id.Edwards25519), known);
        deployCodeTo("HardnessMarket", creationArgs(Curves.Id.Edwards25519), prod);
        HardnessMarket opened = HardnessMarket(known);
        HardnessMarket actual = HardnessMarket(prod);
        assertEq(uint8(opened.curve()), uint8(Curves.Id.Edwards25519));
        assertEq(opened.challengeXHi(), 0);
        assertEq(opened.challengeYHi(), 0);
        assertTrue(Edwards25519.inSubgroup(actual.challengeX(), actual.challengeY()));
        assertDistinct(opened, actual);
        assertTrue(opened.challengeX() != market.challengeX() || opened.challengeY() != market.challengeY());
        assertTrue(Curves.onCurve(Curves.Id.Edwards25519, Curves.point(0, opened.challengeX(), 0, opened.challengeY())));
        assertTrue(Curves.onCurve(Curves.Id.Edwards25519, Curves.point(0, actual.challengeX(), 0, actual.challengeY())));
        _assertKnownKeyOnly(opened, actual);
    }

    function testBls12G2KnownKeyOpens() public {
        address known = address(uint160(0x80000000 | 0x2a80));
        address prod = address(uint160(0x90000000 | 0x2a80));
        address linked = address(uint160(0xa0000000 | 0x2a80));
        deployCodeTo("KnownKeyMarket", creationArgs(Curves.Id.Bls12G2), known);
        deployCodeTo("HardnessMarket", creationArgs(Curves.Id.Bls12G2), prod);
        deployCodeTo("HardnessMarket", creationArgs(Curves.Id.Bls12G2, END + 1, prod), linked);
        HardnessMarket opened = HardnessMarket(known);
        HardnessMarket actual = HardnessMarket(prod);
        assertEq(uint8(opened.curve()), uint8(Curves.Id.Bls12G2));
        assertDistinct(opened, actual);
        assertTrue(opened.challengeXIm() != 0 || opened.challengeXImHi() != 0);
        assertTrue(Curves.onCurve(Curves.Id.Bls12G2, opened.challengePoint()));
        assertTrue(Curves.onCurve(Curves.Id.Bls12G2, actual.challengePoint()));
        assertEq(
            keccak256(abi.encode(HardnessMarket(linked).challengePoint())),
            keccak256(abi.encode(actual.challengePoint()))
        );
        _assertKnownKeyOnly(opened, actual);
    }

    function _assertKnownKeyOnly(HardnessMarket known, HardnessMarket actual) private {
        known.submitProof(1);
        assertEq(known.challengeSolvedAt(), block.timestamp);
        vm.expectRevert(HardnessMarket.InvalidOpening.selector);
        actual.submitProof(1);
        assertEq(actual.challengeSolvedAt(), 0);
    }
}
