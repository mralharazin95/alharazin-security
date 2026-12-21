// Synthetic fixture (WP-C/J): a minimal vault. Not a real contract.
pragma solidity ^0.8.0;
contract Vault {
    mapping(address => uint256) public balance;
    function withdraw(uint256 amount) external {
        require(balance[msg.sender] >= amount);
        balance[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
}
