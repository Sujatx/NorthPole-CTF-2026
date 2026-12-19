// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title SantaVault - holds the master key to the Gift Distribution System
/// @notice Only someone who knows the secret phrase can unlock the vault.
/// @dev "secret" is private, so nobody can read it. Right?
contract SantaVault {
    address public owner;
    bool public locked = true;
    uint256 public unlockAttempts;
    string private secret;
    mapping(address => bool) public trustedElves;

    event Unlocked(address by);

    constructor(string memory _secret) {
        owner = msg.sender;
        secret = _secret;
    }

    function unlock(string calldata guess) external {
        unlockAttempts++;
        require(keccak256(bytes(guess)) == keccak256(bytes(secret)), "Naughty!");
        locked = false;
        trustedElves[msg.sender] = true;
        emit Unlocked(msg.sender);
    }
}
