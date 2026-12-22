import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  canonicalizeJson,
  pinBioIpMetadata,
  sha256Hex,
} from './pinata';
import { verifyIr8536AndPqc } from './verify-bioip';

const bytesToHex = (bytes: Uint8Array): `0x${string}` =>
  `0x${Buffer.from(bytes).toString('hex')}`;

const hexToBytes = (hex: string): Uint8Array =>
  Uint8Array.from(Buffer.from(hex.replace(/^0x/, ''), 'hex'));

async function run() {
  console.log('=== NIST IR 8536 + ML-DSA-65 Local Round-Trip Test ===\n');

  // 1. Generate ephemeral ML-DSA-65 keypair
  const { publicKey, secretKey } = ml_dsa65.keygen();

  // 2. Build unsigned manifest (all fields except attribution.pqcSignature)
  const unsignedManifest = {
    schemaVersion: '1.0.0-ir8536',
    recordId: 'ddoc-2026-arb-002',
    createdAt: new Date().toISOString(),
    decisionContext: {
      purpose: 'Post-quantum provenance amendment for Genesis BioIP record',
      riskTier: 'HIGH',
    },
    artifact: {
      forensicHash:
        '0x95bb39ac4847fb4c7a712db95ec17e6c78367ef35a2d8f9f4e1e2c6300e04d46',
      ciphertextHash:
        '0xf2ca1bb6c7e907d06dafe4687e579fce76b37e4e93b7605022da52e6ccc26fd2',
      encryption: {
        cipher: 'ChaCha20-Poly1305',
        kem: 'ML-KEM-512',
      },
      payloadCid: 'QmeomffUNfmQy76CQGy9NdmqEnnHU9soCexBnGU3ezPHVH',
    },
    lifecycle: {
      eventType: 'AMEND',
      supersedesRecordId: 'ddoc-2026-arb-001',
      supersedesCid: 'QmS4JMRQAk5MPKwds1QtAvDCEJ53keivzkJy3n5rG7z4CS',
      reason: 'Upgrading Genesis Record #1 metadata to NIST IR 8536 with ML-DSA-65 attribution',
    },
    attribution: {
      entity: {
        identifierType: 'ORCID',
        identifierValue: '0000-0002-5071-9051',
        legalName: 'ZeroLabz',
      },
      walletAddress: '0x3e86A09B37e9E77a3fDeb67b88fe015ed1c53842',
    },
    predecessors: [
      {
        relationship: 'SUPERSEDES',
        disclosureState: 'AVAILABLE',
        recordId: 'ddoc-2026-arb-001',
        location: 'ipfs://QmS4JMRQAk5MPKwds1QtAvDCEJ53keivzkJy3n5rG7z4CS',
        hash: '0x6fcef82c290dce818c241716d9df5c9a2a210bbfd7298af1296ab078250cdedf',
      },
      {
        relationship: 'DERIVED_FROM',
        disclosureState: 'WITHHELD_IP',
        location: null,
        hash: null,
        gapNote: 'Upstream proprietary reagent dataset withheld under NDA',
        alternativeEvidence: {
          evidenceType: 'THIRD_PARTY_AUDIT',
          location: 'ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi',
          hash: '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        },
      },
    ],
    anchor: {
      chainId: 42161,
      contractAddress: '0x1c820680826583681b457bfd4702e2e1314f8c83',
      txHash: null,
    },
  };

  // 3. Canonicalize, hash, and sign with ML-DSA-65
  const signedCanonicalHash = sha256Hex(canonicalizeJson(unsignedManifest));
  const sigBytes = ml_dsa65.sign(hexToBytes(signedCanonicalHash), secretKey);

  const signedManifest = {
    ...unsignedManifest,
    attribution: {
      ...unsignedManifest.attribution,
      pqcSignature: {
        algorithm: 'ML-DSA-65' as const,
        publicKeyHex: bytesToHex(publicKey),
        signatureHex: bytesToHex(sigBytes),
        signedCanonicalHash,
      },
    },
  };

  // 4. Test pinata.ts (dryRun: true validates schema & hashes without calling Pinata)
  const pinResult = await pinBioIpMetadata(signedManifest, { dryRun: true });
  console.log(`[PASS] pinata.ts dry-run validated schema -> manifestHash: ${pinResult.manifestHash}`);

  // 5. Test verifyIr8536AndPqc on valid signed manifest
  const verified = verifyIr8536AndPqc(signedManifest);
  console.log(
    `[PASS] verifyIr8536AndPqc verified ${verified.attribution.pqcSignature.algorithm} for ${verified.recordId}`
  );

  // 6. Negative test: tamper with a field after signing
  const tampered = structuredClone(signedManifest);
  tampered.decisionContext.riskTier = 'LOW';
  try {
    verifyIr8536AndPqc(tampered);
    console.error('[FAIL] Tampered manifest was NOT rejected!');
    process.exitCode = 1;
  } catch (err) {
    console.log(`[PASS] Tamper check rejected modified manifest: ${(err as Error).message}`);
  }
}

run().catch((err) => {
  console.error('Test failed:', err);
  process.exitCode = 1;
});
