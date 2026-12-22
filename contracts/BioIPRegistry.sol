// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

contract BioIPRegistry {
    struct BioIPRecord {
        uint256 recordId;
        address creator;
        uint64 anchoredAt;
        bool nonCommercialAllowed;
        uint16 commercialRevShareBps; // e.g., 500 = 5.00%
        bytes32 forensicHash;
        bytes32 ciphertextHash;
        bytes32 ipMetadataHash;
        string documentId;
        string storagePointer;
        string ipMetadataURI;
    }

    address public immutable owner;
    uint256 public totalRecords;

    mapping(uint256 => BioIPRecord) public records;
    mapping(bytes32 => uint256) public recordIdByForensicHash;

    event BioIPAnchored(
        uint256 indexed recordId,
        address indexed creator,
        bytes32 indexed forensicHash,
        bytes32 ciphertextHash,
        string documentId,
        string storagePointer,
        string ipMetadataURI,
        bool nonCommercialAllowed,
        uint16 commercialRevShareBps
    );

    error Unauthorized();
    error DuplicateForensicHash(bytes32 forensicHash);
    error InvalidHash();
    error InvalidRevShare(uint16 bps);

    constructor() {
        owner = msg.sender;
    }

    function anchorBioIP(
        string calldata documentId,
        bytes32 forensicHash,
        bytes32 ciphertextHash,
        bytes32 ipMetadataHash,
        string calldata storagePointer,
        string calldata ipMetadataURI,
        bool nonCommercialAllowed,
        uint16 commercialRevShareBps
    ) external returns (uint256 recordId) {
        if (msg.sender != owner) revert Unauthorized();
        if (forensicHash == bytes32(0) || ciphertextHash == bytes32(0)) revert InvalidHash();
        if (recordIdByForensicHash[forensicHash] != 0) revert DuplicateForensicHash(forensicHash);
        if (commercialRevShareBps > 10_000) revert InvalidRevShare(commercialRevShareBps);

        recordId = ++totalRecords;
        records[recordId] = BioIPRecord({
            recordId: recordId,
            creator: msg.sender,
            anchoredAt: uint64(block.timestamp),
            nonCommercialAllowed: nonCommercialAllowed,
            commercialRevShareBps: commercialRevShareBps,
            forensicHash: forensicHash,
            ciphertextHash: ciphertextHash,
            ipMetadataHash: ipMetadataHash,
            documentId: documentId,
            storagePointer: storagePointer,
            ipMetadataURI: ipMetadataURI
        });

        recordIdByForensicHash[forensicHash] = recordId;

        emit BioIPAnchored(
            recordId,
            msg.sender,
            forensicHash,
            ciphertextHash,
            documentId,
            storagePointer,
            ipMetadataURI,
            nonCommercialAllowed,
            commercialRevShareBps
        );
    }

    function getRecordByForensicHash(bytes32 forensicHash) external view returns (BioIPRecord memory) {
        return records[recordIdByForensicHash[forensicHash]];
    }
}