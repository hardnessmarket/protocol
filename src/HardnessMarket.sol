// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IERC20, SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IPoolManager} from "@uniswap/v4-core/src/interfaces/IPoolManager.sol";
import {IHooks} from "@uniswap/v4-core/src/interfaces/IHooks.sol";
import {Hooks} from "@uniswap/v4-core/src/libraries/Hooks.sol";
import {ProtocolFeeLibrary} from "@uniswap/v4-core/src/libraries/ProtocolFeeLibrary.sol";
import {StateLibrary} from "@uniswap/v4-core/src/libraries/StateLibrary.sol";
import {TickMath} from "@uniswap/v4-core/src/libraries/TickMath.sol";
import {Currency} from "@uniswap/v4-core/src/types/Currency.sol";
import {PoolKey} from "@uniswap/v4-core/src/types/PoolKey.sol";
import {BalanceDelta} from "@uniswap/v4-core/src/types/BalanceDelta.sol";
import {ModifyLiquidityParams, SwapParams} from "@uniswap/v4-core/src/types/PoolOperation.sol";
import {Share} from "./Assets.sol";
import {Chains} from "./Chains.sol";
import {Curves} from "./Curves.sol";
import {PublicBreakRegistry} from "./PublicBreakRegistry.sol";

/// @notice One market on Ethereum mainnet or Sepolia. All quantities use six decimals.
/// The hook address must have exactly FLAGS in its low 14 bits (mine a CREATE2 salt).
/// Pass `address(0)` as the anchor for an independent challenge, or reuse an unsolved challenge
/// from an existing anchor. The anchor verifies and records solutions for all linked markets.
/// Traders must verify the anchor and registry bytecode. Either a challenge solution or a public
/// break for the same curve settles a market YES if recorded on-chain by its deadline.
contract HardnessMarket is ReentrancyGuard {
    using SafeERC20 for IERC20;

    IERC20 public immutable USDC;
    IPoolManager public immutable MANAGER;
    PublicBreakRegistry public immutable publicBreakRegistry;
    uint160 public constant FLAGS = Hooks.BEFORE_INITIALIZE_FLAG | Hooks.BEFORE_ADD_LIQUIDITY_FLAG
        | Hooks.BEFORE_REMOVE_LIQUIDITY_FLAG | Hooks.BEFORE_SWAP_FLAG;
    Share public immutable yes;
    Share public immutable no;
    /// @dev This market for an independent challenge. Linked expiries name that market.
    address public immutable anchor;
    uint256 public immutable deadline;
    bytes32 public immutable seed;
    Curves.Id public immutable curve;
    /// @dev Challenge coordinates are `challengeXHi << 256 | challengeX` and the same split for Y.
    /// The high words are zero when the field fits in uint256.
    uint256 public immutable challengeXHi;
    uint256 public immutable challengeX;
    uint256 public immutable challengeYHi;
    uint256 public immutable challengeY;
    /// @dev Imaginary Fp2 components for BLS12-381 G2 (x = real + imaginary·i, same split); zero for other curves.
    uint256 public immutable challengeXImHi;
    uint256 public immutable challengeXIm;
    uint256 public immutable challengeYImHi;
    uint256 public immutable challengeYIm;
    /// @dev Anchor only: the timestamp of the first accepted challenge solution, or zero.
    uint256 private _challengeSolvedAt;

    enum Side {
        BuyYes,
        SellYes,
        BuyNo,
        SellNo
    }

    error InvalidConfiguration();
    error InvalidOpening();
    error ChallengeAlreadySolved();
    error OnlyAnchor();
    error Closed();
    error ZeroLiquidityChange();
    error OnlyManager();
    error PriceLimit();
    error ProtocolFeeEnabled();
    event Trade(address indexed trader, Side side, address indexed recipient, uint256 input, uint256 output);
    event ChallengeSolved(uint256 timestamp, uint256 scalar);

    /// @param network Chain id this deployment targets, `Chains.MAINNET` or `Chains.SEPOLIA`.
    /// It must equal the executing chain and selects the USDC and PoolManager addresses.
    /// @param registry The deployed PublicBreakRegistry. Traders must verify its runtime bytecode.
    constructor(
        uint256 network,
        uint64 tradingEnd,
        uint160 initialSqrtPriceX96,
        Curves.Id curve_,
        address anchor_,
        PublicBreakRegistry registry
    ) {
        require(
            block.chainid == network && tradingEnd > block.timestamp
                && uint160(address(this)) & Hooks.ALL_HOOK_MASK == FLAGS && address(registry).code.length != 0
                && registry.firstBreakAt(curve_) == 0,
            InvalidConfiguration()
        );
        (USDC, MANAGER) = Chains.addresses(network);
        deadline = tradingEnd;
        curve = curve_;
        publicBreakRegistry = registry;
        Curves.Point memory challenge;
        if (anchor_ == address(0)) {
            bytes32 entropy = blockhash(block.number - 256);
            require(entropy != 0, InvalidConfiguration());
            anchor = address(this);
            seed = entropy;
            // Address and curve id keep same-block markets from sharing a discrete log.
            challenge = Curves.derive(curve_, keccak256(abi.encode("challenge", address(this), curve_, entropy)));
        } else {
            HardnessMarket shared = HardnessMarket(anchor_);
            require(
                shared.anchor() == anchor_ && shared.curve() == curve_
                    && address(shared.publicBreakRegistry()) == address(registry) && shared.challengeSolvedAt() == 0,
                InvalidConfiguration()
            );
            anchor = anchor_;
            seed = shared.seed();
            challenge = shared.challengePoint();
        }
        challengeXHi = challenge.xHi;
        challengeX = challenge.xLo;
        challengeYHi = challenge.yHi;
        challengeY = challenge.yLo;
        challengeXImHi = challenge.xImHi;
        challengeXIm = challenge.xImLo;
        challengeYImHi = challenge.yImHi;
        challengeYIm = challenge.yImLo;
        yes = new Share("YES");
        no = new Share("NO");
        MANAGER.initialize(poolKey(), initialSqrtPriceX96);
    }

    /// @dev v4 skips callbacks for actions initiated by the hook itself. All other callers
    /// hit the enabled before-hook selector and revert (there is deliberately no fallback).
    function poolKey() public view returns (PoolKey memory key) {
        address currency0 = address(yes);
        address currency1 = address(USDC);
        if (currency0 > currency1) (currency0, currency1) = (currency1, currency0);
        return PoolKey(Currency.wrap(currency0), Currency.wrap(currency1), 0, 1, IHooks(address(this)));
    }

    /// @notice When the shared challenge was solved on-chain, or zero if still unsolved.
    function challengeSolvedAt() public view returns (uint256) {
        return anchor == address(this) ? _challengeSolvedAt : HardnessMarket(anchor).challengeSolvedAt();
    }

    function trading() public view returns (bool) {
        return block.timestamp <= deadline && !yesWins();
    }

    function resolved() public view returns (bool) {
        return block.timestamp > deadline || yesWins();
    }

    /// @notice True once either YES condition is met. If false, check `resolved()` to distinguish pending from NO.
    function yesWins() public view returns (bool) {
        uint256 solvedAt = challengeSolvedAt();
        if (solvedAt != 0 && solvedAt <= deadline) return true;
        uint256 publishedAt = publicBreakRegistry.firstBreakAt(curve);
        return publishedAt != 0 && publishedAt <= deadline;
    }

    function split(uint256 amount) external nonReentrant {
        require(trading(), Closed());
        USDC.safeTransferFrom(msg.sender, address(this), amount);
        _mintPair(msg.sender, amount);
    }

    function _mintPair(address to, uint256 amount) private {
        yes.mint(to, amount);
        no.mint(to, amount);
    }

    function merge(uint256 amount) external nonReentrant {
        _burnPair(msg.sender, amount);
        USDC.safeTransfer(msg.sender, amount);
    }

    function _burnPair(address account, uint256 amount) private {
        yes.burn(account, amount);
        no.burn(account, amount);
    }

    function redeem(uint256 amount) external nonReentrant {
        bool won = yesWins();
        require(won || block.timestamp > deadline, Closed());
        (won ? yes : no).burn(msg.sender, amount);
        USDC.safeTransfer(msg.sender, amount);
    }

    /// @notice Publish the scalar directly to the anchor. All linked markets use this timestamp.
    /// An expired anchor still accepts a solution because a linked market can have a later deadline.
    function submitProof(uint256 scalar) external nonReentrant {
        require(anchor == address(this), OnlyAnchor());
        require(_challengeSolvedAt == 0, ChallengeAlreadySolved());
        require(_matches(scalar), InvalidOpening());
        _challengeSolvedAt = block.timestamp;
        emit ChallengeSolved(block.timestamp, scalar);
    }

    function _matches(uint256 scalar) internal view virtual returns (bool) {
        return Curves.matches(curve, scalar, challengePoint());
    }

    /// @notice The challenge as one point. The imaginary words are zero unless the curve is BLS12-381 G2.
    function challengePoint() public view returns (Curves.Point memory) {
        return Curves.Point(
            challengeXHi,
            challengeX,
            challengeYHi,
            challengeY,
            challengeXImHi,
            challengeXIm,
            challengeYImHi,
            challengeYIm
        );
    }

    function inputToken(Side side) public view returns (IERC20) {
        if (side == Side.SellYes) return yes;
        if (side == Side.SellNo) return no;
        return USDC;
    }

    /// @notice Swap the caller's approved input. BuyNo returns its USDC rebate in addition to issuing NO.
    function swap(Side side, uint128 amount, uint128 minOutput, address recipient)
        external
        nonReentrant
        returns (uint256 output)
    {
        require(trading(), Closed());
        require(amount > 0 && amount <= uint128(type(int128).max) && recipient != address(0), InvalidOpening());
        inputToken(side).safeTransferFrom(msg.sender, address(this), amount);
        output =
            abi.decode(MANAGER.unlock(abi.encode(false, abi.encode(side, amount, recipient, minOutput))), (uint256));
        emit Trade(msg.sender, side, recipient, amount, output);
    }

    /// @notice Add to your position while trading is open, or withdraw from it at any time.
    /// Each caller has a separate position per tick range. Signed limits bound the maximum debit or minimum credit.
    function liquidity(int24 lower, int24 upper, int128 change, int128 minDelta0, int128 minDelta1)
        external
        nonReentrant
    {
        require(change != 0, ZeroLiquidityChange());
        if (change > 0) require(trading(), Closed());
        MANAGER.unlock(abi.encode(true, abi.encode(msg.sender, lower, upper, change, minDelta0, minDelta1)));
    }

    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        require(msg.sender == address(MANAGER), OnlyManager());
        (bool isLiquidity, bytes memory action) = abi.decode(data, (bool, bytes));
        if (isLiquidity) {
            _modifyLiquidity(action);
            return "";
        }
        (Side side, uint256 amount, address recipient, uint128 minimum) =
            abi.decode(action, (Side, uint256, address, uint128));
        uint256 output = _trade(side, amount, recipient);
        require(output >= minimum, PriceLimit());
        return abi.encode(output);
    }

    function _modifyLiquidity(bytes memory action) private {
        (address lp, int24 lowerTick, int24 upperTick, int128 liquidityChange, int128 minDelta0, int128 minDelta1) =
            abi.decode(action, (address, int24, int24, int128, int128, int128));
        PoolKey memory key = poolKey();
        // The manager sees the market as the owner, so the salt isolates each LP's position.
        bytes32 salt = bytes32(uint256(uint160(lp)));
        (BalanceDelta delta,) =
            MANAGER.modifyLiquidity(key, ModifyLiquidityParams(lowerTick, upperTick, liquidityChange, salt), "");
        int128 delta0 = delta.amount0();
        int128 delta1 = delta.amount1();
        require(delta0 >= minDelta0 && delta1 >= minDelta1, PriceLimit());
        _settleDelta(key.currency0, delta0, lp);
        _settleDelta(key.currency1, delta1, lp);
    }

    /// @dev Buying YES and selling NO both pay USDC to acquire YES from the pool.
    function _zeroForOne(PoolKey memory key, Side side) private view returns (bool) {
        bool buysYesFromPool = side == Side.BuyYes || side == Side.SellNo;
        return (Currency.unwrap(key.currency0) == address(USDC)) == buysYesFromPool;
    }

    function _directionFee(PoolKey memory key, bool zeroForOne) private view returns (uint16) {
        (,, uint24 protocolFee,) = StateLibrary.getSlot0(MANAGER, key.toId());
        return zeroForOne
            ? ProtocolFeeLibrary.getZeroForOneFee(protocolFee)
            : ProtocolFeeLibrary.getOneForZeroFee(protocolFee);
    }

    function _trade(Side side, uint256 amount, address recipient) private returns (uint256) {
        PoolKey memory key = poolKey();
        bool zeroForOne = _zeroForOne(key, side);
        require(_directionFee(key, zeroForOne) == 0, ProtocolFeeEnabled());
        // BuyNo splits amount USDC and sells the YES leg. SellNo buys exactly amount YES
        // on flash accounting and merges it with the deposited NO before paying the pool.
        if (side == Side.BuyNo) _mintPair(address(this), amount);
        bool exactOutput = side == Side.SellNo;
        BalanceDelta delta = MANAGER.swap(
            key,
            SwapParams(
                zeroForOne,
                exactOutput ? int256(amount) : -int256(amount),
                zeroForOne ? TickMath.MIN_SQRT_PRICE + 1 : TickMath.MAX_SQRT_PRICE - 1
            ),
            ""
        );
        int128 inputDelta = zeroForOne ? delta.amount0() : delta.amount1();
        int128 outputDelta = zeroForOne ? delta.amount1() : delta.amount0();
        require(inputDelta < 0 && outputDelta > 0, PriceLimit());
        uint256 poolCost = uint256(-int256(inputDelta));
        uint256 poolOutput = uint128(outputDelta);
        require(exactOutput ? poolOutput == amount && poolCost < amount : poolCost == amount, PriceLimit());

        Currency inputCurrency = zeroForOne ? key.currency0 : key.currency1;
        Currency outputCurrency = zeroForOne ? key.currency1 : key.currency0;
        if (exactOutput) {
            MANAGER.take(outputCurrency, address(this), poolOutput);
            _burnPair(address(this), amount);
        }
        _settleDelta(inputCurrency, inputDelta, address(this));
        if (exactOutput) {
            uint256 proceeds = amount - poolCost;
            USDC.safeTransfer(recipient, proceeds);
            return proceeds;
        }
        MANAGER.take(outputCurrency, recipient, poolOutput);
        if (side == Side.BuyNo) no.transfer(recipient, amount);
        // For BuyNo, minOutput is the minimum USDC rebate on a fixed amount of NO.
        return poolOutput;
    }

    function _settleDelta(Currency currency, int128 delta, address account) private {
        if (delta > 0) MANAGER.take(currency, account, uint128(delta));
        if (delta < 0) {
            uint256 owed = uint256(-int256(delta));
            MANAGER.sync(currency);
            IERC20 asset = IERC20(Currency.unwrap(currency));
            if (account == address(this)) {
                asset.safeTransfer(address(MANAGER), owed);
            } else {
                asset.safeTransferFrom(account, address(MANAGER), owed);
            }
            require(MANAGER.settle() == owed, InvalidOpening());
        }
    }
}
