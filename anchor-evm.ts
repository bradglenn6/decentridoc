import { readFile } from 'node:fs/promises';
import {
  createPublicClient,
  createWalletClient,
  decodeEventLog,
  formatEther,
  formatGwei,
  http,
  type Chain,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { arbitrum, arbitrumSepolia, base, baseSepolia } from 'viem/chains';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import 'dotenv/config';
import {
  canonicalizeJson,
  pinBioIpMetadata,
  pinFileToIpfs,
  sha256Hex,
} from './scripts/pinata';
import { verifyIr8536AndPqc } from './scripts/verify-bioip';

const CHAINS: Record<string, { chain: Chain; defaultRpc: string; explorer: string }> = {
  base: { chain: base, defaultRpc: 'https://mainnet.base.org', explorer: 'https://basescan.org' },
  arbitrum: { chain: arbitrum, defaultRpc: 'https://arb1.arbitrum.io/rpc', explorer: 'https://arbiscan.io' },
  baseSepolia: { chain: baseSepolia, defaultRpc: 'https://sepolia.base.org', explorer: 'https://sepolia.basescan.org' },
  arbitrumSepolia: { chain: arbitrumSepolia, defaultRpc: 'https://sepolia-rollup.arbitrum.io/rpc', explorer: 'https://sepolia.arbiscan.io' },
};

const bytesToHex = (bytes: Uint8Array): `0x${string}` =>
  `0x${Buffer.from(bytes).toString('hex')}`;

const hexToBytes = (hex: string): Uint8Array =>
  Uint8Array.from(Buffer.from(hex.trim().replace(/^0x/, ''), 'hex'));

function parseCliArgs() {
  const args = process.argv.slice(2);
  const dryRun = args.includes('--dry-run');
  const artifactPath = args.find((a) => !a.startsWith('--')) || process.env.BIOIP_FILE_PATH;
  if (!artifactPath) {
    throw new Error('Pass an encrypted BioIP file path: npx tsx anchor-evm.ts ./file.enc [--dry-run]');
  }
  return { dryRun, artifactPath };
}

function loadMlDsa65Keypair(dryRun: boolean): {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  ephemeral: boolean;
} {
  const pubHex = process.env.ML_DSA_65_PUBLIC_KEY_HEX?.trim();
  const secHex = process.env.ML_DSA_65_SECRET_KEY_HEX?.trim();

  if (pubHex && secHex) {
    return {
      publicKey: hexToBytes(pubHex),
      secretKey: hexToBytes(secHex),
      ephemeral: false,
    };
  }

  if (!dryRun) {
    throw new Error(
      'Missing ML_DSA_65_PUBLIC_KEY_HEX / ML_DSA_65_SECRET_KEY_HEX in .env (required for LIVE anchoring).'
    );
  }

  const kp = ml_dsa65.keygen();
  return { ...kp, ephemeral: true };
}

async function anchorEvm() {
  const { dryRun, artifactPath } = parseCliArgs();

  const rawKey = process.env.WALLET_PRIVATE_KEY?.trim().replace(/^['"]|['"]$/g, '');
  if (!rawKey) throw new Error('Missing WALLET_PRIVATE_KEY in .env');
  const privateKey = (rawKey.startsWith('0x') ? rawKey : `0x${rawKey}`) as Hex;
  if (!/^0x[0-9a-fA-F]{64}$/.test(privateKey)) {
    throw new Error(`Invalid WALLET_PRIVATE_KEY format (got ${privateKey.length} chars).`);
  }
  const account = privateKeyToAccount(privateKey);

  const deployment = JSON.parse(await readFile('registry-deployment.json', 'utf8'));
  const target = CHAINS[deployment.chainKey];
  if (!target) throw new Error(`Unknown chainKey in registry-deployment.json: ${deployment.chainKey}`);

  const rpcUrl = process.env.EVM_RPC_URL || target.defaultRpc;
  const registryAddress = (process.env.BIOIP_REGISTRY_ADDRESS || deployment.contractAddress) as Hex;
  const documentId = process.env.BIOIP_DOCUMENT_ID || 'ddoc-2026-arb-002';
  const nonCommercialAllowed = true;
  const commercialRevShareBps = Number(process.env.COMMERCIAL_REV_SHARE_BPS || '500'); // 5.00%

  const publicClient = createPublicClient({ chain: target.chain, transport: http(rpcUrl) });
  const walletClient = createWalletClient({ account, chain: target.chain, transport: http(rpcUrl) });

  // 1. Pre-flight check
  const [chainId, balanceWei, gasPriceWei] = await Promise.all([
    publicClient.getChainId(),
    publicClient.getBalance({ address: account.address }),
    publicClient.getGasPrice(),
  ]);

  const mlDsaKeys = loadMlDsa65Keypair(dryRun);

  console.log(`${target.chain.name} Pre-Flight Check:`);
  console.log(`Mode          : ${dryRun ? 'DRY-RUN (no Pinata upload, no tx broadcast)' : 'LIVE'}`);
  console.log(`Wallet        : ${account.address}`);
  console.log(`PQC Key       : ML-DSA-65 (${mlDsaKeys.ephemeral ? 'ephemeral dry-run key' : 'loaded from .env'})`);
  console.log(`Chain ID      : ${chainId}`);
  console.log(`Registry      : ${registryAddress}`);
  console.log(`ETH Balance   : ${formatEther(balanceWei)} ETH`);
  console.log(`Gas Price     : ${formatGwei(gasPriceWei)} Gwei`);

  if (!dryRun && balanceWei === 0n) {
    throw new Error(`Zero ETH balance on ${target.chain.name}. Fund ${account.address} or use --dry-run.`);
  }

  const supersedesRecordId = process.env.BIOIP_SUPERSEDES_RECORD_ID?.trim() || null;
  const supersedesCid = process.env.BIOIP_SUPERSEDES_CID?.trim() || null;
  const isAmend = Boolean(supersedesRecordId && supersedesCid);

  if (Boolean(supersedesRecordId) !== Boolean(supersedesCid)) {
    throw new Error(
      'AMEND mode requires both BIOIP_SUPERSEDES_RECORD_ID and BIOIP_SUPERSEDES_CID.'
    );
  }

  // 2. Hash (or pin) encrypted BioIP artifact
  let storageUri: string;
  let payloadCid: string;
  let ciphertextHash: `0x${string}`;

  if (dryRun) {
    const fileBytes = new Uint8Array(await readFile(artifactPath));
    ciphertextHash = sha256Hex(fileBytes) as `0x${string}`;
    payloadCid = 'bafybeidryrunplaceholder0000000000000000000000000000000000';
    storageUri = `ipfs://${payloadCid}`;
    console.log('\n[DRY-RUN] Hashed Encrypted Artifact Locally:');
  } else {
    const pinnedFile = await pinFileToIpfs(artifactPath, `${documentId}-artifact`);
    storageUri = pinnedFile.uri;
    payloadCid = pinnedFile.uri.replace(/^ipfs:\/\//, '');
    ciphertextHash = sha256Hex(new Uint8Array(await readFile(artifactPath))) as `0x${string}`;
    console.log('\nPinned Encrypted Artifact to IPFS:');
  }
  console.log(`Storage URI   : ${storageUri}`);
  console.log(`Cipher Hash   : ${ciphertextHash}`);

  // 3. Compute canonical forensicHash over BioIP payload envelope
  const createdAt = new Date().toISOString();
  const decentriDocPayload = {
    schema: 'decentridoc.bioip.v1',
    documentId,
    title: process.env.BIOIP_TITLE || 'Verified DecentriDoc BioIP Record',
    creator: account.address,
    createdAt,
    storagePointer: storageUri,
    ciphertextHash,
    encryption: 'ChaCha20-Poly1305',
    licensing: {
      nonCommercialAllowed,
      commercialRevShareBps,
    },
  };
  const forensicHash = sha256Hex(canonicalizeJson(decentriDocPayload)) as `0x${string}`;

  // 4. Build NIST IR 8536 manifest & sign canonical hash with ML-DSA-65

  const unsignedManifest = {
    schemaVersion: '1.0.0-ir8536' as const,
    recordId: documentId,
    createdAt,
    decisionContext: {
      purpose:
        process.env.BIOIP_PURPOSE ||
        'Post-quantum verifiable BioIP provenance record anchored on Arbitrum One',
      riskTier: (process.env.BIOIP_RISK_TIER || 'HIGH') as 'LOW' | 'MEDIUM' | 'HIGH',
    },
    artifact: {
      forensicHash,
      ciphertextHash,
      encryption: {
        cipher: 'ChaCha20-Poly1305',
        kem: 'ML-KEM-512',
      },
      payloadCid,
    },
    lifecycle: isAmend
      ? {
          eventType: 'AMEND' as const,
          supersedesRecordId,
          supersedesCid,
          reason:
            process.env.BIOIP_AMEND_REASON ||
            'Amending prior BioIP record with NIST IR 8536 + ML-DSA-65 provenance',
        }
      : {
          eventType: 'CREATE' as const,
          supersedesRecordId: null,
        },
    attribution: {
      entity: {
        identifierType: 'ORCID',
        identifierValue: process.env.BIOIP_ENTITY_ORCID || '0000-0002-5071-9051',
        legalName: process.env.BIOIP_ENTITY_NAME || 'ZeroLabz',
      },
      walletAddress: account.address,
    },
    predecessors: isAmend
      ? [
          {
            relationship: 'SUPERSEDES',
            disclosureState: 'AVAILABLE' as const,
            recordId: supersedesRecordId,
            location: `ipfs://${supersedesCid}`,
            hash: process.env.BIOIP_SUPERSEDES_HASH || null,
          },
        ]
      : [],
    anchor: {
      chainId,
      contractAddress: registryAddress,
      txHash: null,
    },
  };

  const signedCanonicalHash = sha256Hex(canonicalizeJson(unsignedManifest));
  const sigBytes = ml_dsa65.sign(hexToBytes(signedCanonicalHash), mlDsaKeys.secretKey);

  const signedManifest = {
    ...unsignedManifest,
    attribution: {
      ...unsignedManifest.attribution,
      pqcSignature: {
        algorithm: 'ML-DSA-65' as const,
        publicKeyHex: bytesToHex(mlDsaKeys.publicKey),
        signatureHex: bytesToHex(sigBytes),
        signedCanonicalHash,
      },
    },
  };

  // Self-verify schema + canonical boundary + ML-DSA-65 signature before pinning
  verifyIr8536AndPqc(signedManifest);
  console.log('\n[PASS] Local NIST IR 8536 + ML-DSA-65 self-verification passed.');

  // 5. Validate & pin IR 8536 manifest via scripts/pinata.ts
  const pinned = await pinBioIpMetadata(signedManifest, { dryRun });
  const ipMetadataHash = pinned.manifestHash as `0x${string}`;
  const ipMetadataURI = pinned.uri || `ipfs://${pinned.cid}`;

  console.log(dryRun ? '\n[DRY-RUN] Validated IR 8536 Manifest:' : '\nPinned IR 8536 Manifest to IPFS:');
  console.log(`Manifest URI  : ${ipMetadataURI}`);
  console.log(`Manifest Hash : ${ipMetadataHash}`);
  console.log(`Forensic Hash : ${forensicHash}`);

  if (dryRun) {
    console.log('\nDry-Run Complete — No Pinata upload or transaction sent.');
    return;
  }

  // 6. Simulate & broadcast anchorBioIP
  const { request } = await publicClient.simulateContract({
    address: registryAddress,
    abi: deployment.abi,
    functionName: 'anchorBioIP',
    account,
    args: [
      documentId,
      forensicHash,
      ciphertextHash,
      ipMetadataHash,
      storageUri,
      ipMetadataURI,
      nonCommercialAllowed,
      commercialRevShareBps,
    ],
  });

  const txHash = await walletClient.writeContract(request);
  const receipt = await publicClient.waitForTransactionReceipt({ hash: txHash });

  let recordId = 'unknown';
  for (const log of receipt.logs) {
    try {
      const decoded = decodeEventLog({
        abi: deployment.abi,
        data: log.data,
        topics: log.topics,
      });
      if (decoded.eventName === 'BioIPAnchored') {
        recordId = String((decoded.args as { recordId: bigint }).recordId);
      }
    } catch {
      // ignore non-matching logs
    }
  }

  console.log(`\n${target.chain.name} Anchoring Complete:`);
  console.log(`Record ID     : ${recordId}`);
  console.log(`Tx Hash       : ${txHash}`);
  console.log(`Block         : ${receipt.blockNumber}`);
  console.log(`Explorer      : ${target.explorer}/tx/${txHash}`);
}

anchorEvm().catch((err) => {
  console.error('EVM anchoring failed:', err);
  process.exitCode = 1;
});