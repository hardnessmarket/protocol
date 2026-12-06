// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract Share is ERC20 {
    address private immutable market = msg.sender;
    constructor(string memory label) ERC20(label, label) {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 amount) external {
        require(msg.sender == market);
        _mint(to, amount);
    }

    function burn(address from, uint256 amount) external {
        require(msg.sender == market);
        _burn(from, amount);
    }
}
