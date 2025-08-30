// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

//import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
// Update the IERC20 import to use SafeERC20
import {IERC20, SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract MerkleAirdrop is EIP712 {
    using SafeERC20 for IERC20;
    // Purpose:
    // 1. Manage a list of addresses and corresponding token amounts eligible for the airdrop.
    // 2. Provide a mechanism for eligible users to claim their allocated tokens.

    error MerkleAirdrop_InvalidProof();
    error MerkleAirdrop_AlreadyClaimed();
    error MerkleAirdrop_InvalidSignature();
    // EIP-712 Typehash for our specific claim structure
    // "AirdropClaim(address account,uint256 amount)"

    //bytes32 private constant MESSAGE_TYPEHASH = 0x810786b83997ad50983567660c1d9050f79500bb7c2470579e75690d45184163;
    bytes32 private constant MESSAGE_TYPEHASH = keccak256("AirdropClaim(address account,uint256 amount)");
    // It's good practice to pre-compute this hash: keccak256("AirdropClaim(address account,uint256 amount)")​
    // The struct representing the data to be signed

    struct AirdropClaim {
        address account;
        uint256 amount;
    }

    //address[] claimers;
    bytes32 private immutable i_merkleRoot;
    IERC20 private immutable i_airdropToken;
    //mapping(address => bool) private s_hasRightToClaim;
    mapping(address => bool) private s_hasClaimed;

    event Claim(address indexed account, uint256 amount);

    constructor(bytes32 merkleRoot, IERC20 airdropToken) EIP712("MerkleAirdrop", "1") {
        // Initialize EIP712 with contract name and version
        i_merkleRoot = merkleRoot;
        i_airdropToken = airdropToken;
    }

    function claim(address account, uint256 amount, bytes32[] calldata merkleProof, uint8 v, bytes32 r, bytes32 s)
        external
    {
        if (s_hasClaimed[account]) {
            revert MerkleAirdrop_AlreadyClaimed();
        }
        if (!_isValidSignature(account, getMessage(account, amount), v, r, s)) {
            revert MerkleAirdrop_InvalidSignature();
        }
        // Calculate the leaf node hash
        // This implementation double-hashes the abi.encoded data.
        // Consistency between off-chain leaf generation and on-chain verification is paramount.
        bytes32 leaf = keccak256(bytes.concat(keccak256(abi.encode(account, amount))));

        if (!MerkleProof.verify(merkleProof, i_merkleRoot, leaf)) {
            revert MerkleAirdrop_InvalidProof();
        }
        s_hasClaimed[account] = true;
        emit Claim(account, amount);
        i_airdropToken.safeTransfer(account, amount);
    }

    function getMerkleRoot() external view returns (bytes32) {
        return i_merkleRoot;
    }

    function getAirdropToken() external view returns (IERC20) {
        return i_airdropToken;
    }
    // Function to compute the EIP-712 digest

    function getMessage(address account, uint256 amount) public view returns (bytes32) {
        // 1. Hash the struct instance according to EIP-712 struct hashing rules
        bytes32 structHash = keccak256(
            abi.encode(
                MESSAGE_TYPEHASH,
                AirdropClaim({account: account, amount: amount}) // Encode struct explicitly
            )
        );

        // 2. Combine with domain separator using _hashTypedDataV4 from EIP712 contract
        // _hashTypedDataV4 constructs the EIP-712 digest:
        // keccak256(abi.encodePacked("\x19\x01", _domainSeparatorV4(), structHash))
        return _hashTypedDataV4(structHash);
    }

    function _isValidSignature(
        address expectedSigner, // The address we expect to have signed (claim.account)
        bytes32 digest, // The EIP-712 digest calculated by getMessage
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal pure returns (bool) {
        // Attempt to recover the signer address from the digest and signature components
        // ECDSA.tryRecover is preferred as it handles signature malleability and
        // returns address(0) on failure instead of reverting.
        (address actualSigner,,) = ECDSA.tryRecover(digest, v, r, s);

        // Check two things:
        // 1. Recovery was successful (actualSigner is not the zero address).
        // 2. The recovered signer matches the expected signer (the 'account' parameter).
        return actualSigner != address(0) && actualSigner == expectedSigner;
    }
}
