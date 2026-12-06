// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {IPoolManager} from "@uniswap/v4-core/src/interfaces/IPoolManager.sol";

/// @notice External dependencies for each supported Ethereum network.
library Chains {
    uint256 internal constant MAINNET = 1;
    uint256 internal constant SEPOLIA = 11155111;

    error UnsupportedChain();

    /// @return usdc Circle's six-decimal USDC.
    /// @return manager The canonical Uniswap v4 PoolManager.
    function addresses(uint256 chainId) internal pure returns (IERC20 usdc, IPoolManager manager) {
        if (chainId == MAINNET) {
            return (
                IERC20(0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48),
                IPoolManager(0x000000000004444c5dc75cB358380D2e3dE08A90)
            );
        }
        if (chainId == SEPOLIA) {
            return (
                IERC20(0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238),
                IPoolManager(0xE03A1074c86CFeDd5C142C4F04F1a1536e203543)
            );
        }
        revert UnsupportedChain();
    }
}
