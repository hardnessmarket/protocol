// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Curves} from "./Curves.sol";

/// @notice Records the first on-chain proof of a discrete log for a hash-to-curve output in each group.
/// The group fixes the suite and generator; the submitter supplies only the transcript and scalar.
contract PublicBreakRegistry {
    /// @notice Block timestamp of the first accepted proof for each group, or zero if none.
    mapping(Curves.Id => uint256) public firstBreakAt;

    error BreakAlreadyRecorded();
    error InvalidPublicBreak();

    event PublicBreakRecorded(Curves.Id indexed curve, uint256 timestamp, bytes message, bytes dst, uint256 scalar);

    /// @notice Check the exact message and DST bytes under the fixed suite, using its standard generator.
    function verify(Curves.Id curve, bytes calldata message, bytes calldata dst, uint256 scalar)
        public
        view
        returns (bool)
    {
        if (dst.length == 0) return false;
        (Curves.Point memory target, bool identity) = Curves.hashToCurve(curve, message, dst);
        return !identity && Curves.matches(curve, scalar, target);
    }

    /// @notice Publish a proof for anyone to use. Reverts if this group already has a recorded proof.
    function submit(Curves.Id curve, bytes calldata message, bytes calldata dst, uint256 scalar) external {
        require(firstBreakAt[curve] == 0, BreakAlreadyRecorded());
        require(verify(curve, message, dst, scalar), InvalidPublicBreak());
        firstBreakAt[curve] = block.timestamp;
        emit PublicBreakRecorded(curve, block.timestamp, message, dst, scalar);
    }
}
