import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import 'dotenv/config';
import { readFile } from 'node:fs/promises';
import { createPublicClient, http, parseAbi, type Address } from 'viem';
import { arbitrum } from 'viem/chains';
import {
  assertValidIr8536Manifest,
  canonicalizeJson,
  sha256Hex,
} from './pinata';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

const REGISTRY_ADDRESS = (
  process.env.BIOIP_REGISTRY_ADDRESS ||
  '0x1c820680826583681b457bfd4702e2e1314f8c83'
) as Address;

const RPC_URL = process.env.EVM_RPC_URL || 'https://arb1.arbitrum.io/rpc';

const IPFS_GATEWAYS = [
  ...(process.env.PINATA_GATEWAY ? [process.env.PINATA_GATEWAY.replace(/\/$/, '')] : []),
  'https://w3s.link/ipfs',
  'https://4everland.io/ipfs',
  'https://gateway.pinata.cloud/ipfs',
  'https://ipfs.io/ipfs',
  'https://dweb.link/ipfs',
];

const BIOIP_REGISTRY_ABI = parseAbi([
  'function totalRecords() view returns (uint256)',
  'function records(uint256) view returns (uint256 recordId, address creator, uint64 anchoredAt, bool nonCommercialAllowed, uint16 commercialRevShareBps, bytes32 forensicHash, bytes32 ciphertextHash, bytes32 ipMetadataHash, string documentId, string storagePointer, string ipMetadataURI)',
]);

interface Ir8536Manifest {
  schemaVersion: '1.0.0-ir8536';
  recordId: string;
  artifact: {
    forensicHash: string;
    ciphertextHash: string;
    payloadCid: string;
  };
  lifecycle: {
    eventType: 'CREATE' | 'AMEND' | 'REVOKE' | 'KEY_ROTATE';
    supersedesRecordId?: string | null;
  };
  attribution: {
    entity: {
      identifierType: string;
      identifierValue: string;
      legalName: string;
    };
    walletAddress: string;
    pqcSignature: {
      algorithm: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';
      publicKeyHex: string;
      signatureHex: string;
      signedCanonicalHash: string;
    };
  };
  predecessors: Array<{
    relationship: string;
    disclosureState: 'AVAILABLE' | 'WITHHELD_IP' | 'UNKNOWN_UPSTREAM' | 'ANALOG_BOUNDARY';
    location?: string | null;
    hash?: string | null;
    gapNote?: string;
  }>;
}

const normalizeHex = (value: string): string => {
  const trimmed = value.trim().toLowerCase();
  return trimmed.startsWith('0x') ? trimmed : `0x${trimmed}`;
};

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  return Uint8Array.from(Buffer.from(clean, 'hex'));
}

export function verifyIr8536AndPqc(rawManifest: unknown): Ir8536Manifest {
  // 1. Validate against schemas/decentridoc-ir8536.schema.json
  assertValidIr8536Manifest(rawManifest);
  const manifest = rawManifest as Ir8536Manifest;

  // 2. Strip pqcSignature and recompute canonical SHA-256
  const clone = structuredClone(manifest) as Record<string, unknown>;
  const attrClone = { ...(clone.attribution as Record<string, unknown>) };
  delete attrClone.pqcSignature;
  clone.attribution = attrClone;

  const computedHash = sha256Hex(canonicalizeJson(clone));
  const { algorithm, publicKeyHex, signatureHex, signedCanonicalHash } =
    manifest.attribution.pqcSignature;

  if (normalizeHex(computedHash) !== normalizeHex(signedCanonicalHash)) {
    throw new Error(
      `Canonical hash mismatch: expected ${signedCanonicalHash}, computed ${computedHash}`
    );
  }

  // 3. Verify FIPS 204 ML-DSA signature over the canonical hash bytes
  const msgBytes = hexToBytes(signedCanonicalHash);
  const pubKeyBytes = hexToBytes(publicKeyHex);
  const sigBytes = hexToBytes(signatureHex);

  const verifiers = {
    'ML-DSA-44': ml_dsa44,
    'ML-DSA-65': ml_dsa65,
    'ML-DSA-87': ml_dsa87,
  } as const;

  const isValidSig = verifiers[algorithm].verify(sigBytes, msgBytes, pubKeyBytes);
  if (!isValidSig) {
    throw new Error(
      `Invalid ${algorithm} signature for ${manifest.recordId} (${manifest.attribution.entity.legalName})`
    );
  }

  return manifest;
}

async function fetchIpfsBytes(uri: string): Promise<{ bytes: Uint8Array; sourceUrl: string }> {
  const cidPath = uri.startsWith('ipfs://') ? uri.slice('ipfs://'.length) : uri;
  const urls =
    uri.startsWith('http://') || uri.startsWith('https://')
      ? [uri]
      : IPFS_GATEWAYS.map((gw) => {
          const base = `${gw}/${cidPath}`;
          return process.env.PINATA_GATEWAY &&
            gw === process.env.PINATA_GATEWAY.replace(/\/$/, '') &&
            process.env.PINATA_GATEWAY_TOKEN
            ? `${base}?pinataGatewayToken=${process.env.PINATA_GATEWAY_TOKEN}`
            : base;
        });

  const errors: string[] = [];
  for (const url of urls) {
    try {
      const res = await fetch(url, {
        headers: { 'User-Agent': 'ZeroLabz-DecentriDoc-Verifier/1.0' },
        signal: AbortSignal.timeout(20_000),
      });
      if (!res.ok) {
        errors.push(`${url} -> HTTP ${res.status}`);
        continue;
      }
      const bytes = new Uint8Array(await res.arrayBuffer());
      return { bytes, sourceUrl: url };
    } catch (err) {
      errors.push(`${url} -> ${(err as Error).message}`);
    }
  }

  throw new Error(`Failed to fetch ${uri} from all gateways:\n  ${errors.join('\n  ')}`);
}

function findHashInJson(obj: unknown, targetKeys: string[]): string | undefined {
  if (!obj || typeof obj !== 'object') return undefined;

  if (Array.isArray(obj)) {
    for (const item of obj) {
      if (item && typeof item === 'object') {
        const rec = item as Record<string, unknown>;
        const trait = String(rec.trait_type ?? rec.key ?? rec.name ?? '').toLowerCase();
        if (targetKeys.some((k) => trait === k || trait.replace(/[^a-z0-9]/g, '') === k)) {
          if (typeof rec.value === 'string') return rec.value;
        }
      }
      const nested = findHashInJson(item, targetKeys);
      if (nested) return nested;
    }
    return undefined;
  }

  for (const [key, val] of Object.entries(obj as Record<string, unknown>)) {
    const normalizedKey = key.toLowerCase().replace(/[^a-z0-9]/g, '');
    if (targetKeys.includes(normalizedKey) && typeof val === 'string') {
      return val;
    }
    if (val && typeof val === 'object') {
      const nested = findHashInJson(val, targetKeys);
      if (nested) return nested;
    }
  }
  return undefined;
}

function parseCliArgs() {
  const args = process.argv.slice(2);
  let recordId = 1n;
  let localFilePath: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--file' || arg === '-f') {
      localFilePath = args[++i];
    } else if (/^\d+$/.test(arg)) {
      recordId = BigInt(arg);
    }
  }

  return { recordId, localFilePath };
}

async function main() {
  const { recordId, localFilePath } = parseCliArgs();

  const client = createPublicClient({
    chain: arbitrum,
    transport: http(RPC_URL),
  });

  console.log(`Reading BioIPRegistry at ${REGISTRY_ADDRESS} (Arbitrum One)...`);
  const totalRecords = await client.readContract({
    address: REGISTRY_ADDRESS,
    abi: BIOIP_REGISTRY_ABI,
    functionName: 'totalRecords',
  });

  if (recordId < 1n || recordId > totalRecords) {
    throw new Error(`Record #${recordId} out of range (totalRecords = ${totalRecords}).`);
  }

  const [
    onChainId,
    creator,
    anchoredAt,
    nonCommercialAllowed,
    commercialRevShareBps,
    onChainForensicHash,
    onChainCiphertextHash,
    onChainIpMetadataHash,
    documentId,
    storagePointer,
    ipMetadataURI,
  ] = await client.readContract({
    address: REGISTRY_ADDRESS,
    abi: BIOIP_REGISTRY_ABI,
    functionName: 'records',
    args: [recordId],
  });

  console.log('\n=== On-Chain Record ===');
  console.log(`Record ID        : #${onChainId} of ${totalRecords}`);
  console.log(`Document ID      : ${documentId}`);
  console.log(`Creator          : ${creator}`);
  console.log(`Anchored At      : ${new Date(Number(anchoredAt) * 1000).toISOString()}`);
  console.log(
    `Licensing        : nonCommercial=${nonCommercialAllowed}, revShare=${Number(commercialRevShareBps) / 100}% (${commercialRevShareBps} bps)`
  );
  console.log(`Forensic Hash    : ${onChainForensicHash}`);
  console.log(`Ciphertext Hash  : ${onChainCiphertextHash}`);
  console.log(`IP Metadata Hash : ${onChainIpMetadataHash}`);
  console.log(`Storage Pointer  : ${storagePointer}`);
  console.log(`IP Metadata URI  : ${ipMetadataURI}`);

  let allPassed = true;
  const reportCheck = (label: string, passed: boolean, detail: string) => {
    const icon = passed ? 'PASS' : 'FAIL';
    console.log(`[${icon}] ${label}: ${detail}`);
    if (!passed) allPassed = false;
  };

  console.log('\n=== Cryptographic Verification ===');

  // 1. Fetch IPFS Metadata & verify NIST IR 8536 + ML-DSA (when present)
  const metaFetch = await fetchIpfsBytes(ipMetadataURI);
  const metadataJson = JSON.parse(new TextDecoder().decode(metaFetch.bytes));

  if (metadataJson?.schemaVersion === '1.0.0-ir8536') {
    try {
      const manifest = verifyIr8536AndPqc(metadataJson);
      reportCheck(
        'NIST IR 8536 + ML-DSA',
        true,
        `${manifest.attribution.pqcSignature.algorithm} (${manifest.attribution.entity.legalName} | ${manifest.attribution.entity.identifierType}:${manifest.attribution.entity.identifierValue})`
      );
      console.log(`[INFO] Lifecycle Event: ${manifest.lifecycle.eventType}`);
      for (const pred of manifest.predecessors) {
        if (pred.disclosureState !== 'AVAILABLE') {
          console.log(
            `[GAP] ${pred.relationship} -> ${pred.disclosureState}${pred.gapNote ? ` (${pred.gapNote})` : ''}`
          );
        }
      }
    } catch (err) {
      reportCheck('NIST IR 8536 + ML-DSA', false, (err as Error).message);
    }
  } else {
    console.log('[INFO] Legacy manifest (pre-IR 8536) — skipping PQC schema check');
  }

  // Verify IPFS Metadata SHA-256 (canonical JSON from pinata.ts, raw, compact, or pretty)
  const canonicalMetaHash = sha256Hex(canonicalizeJson(metadataJson));
  const rawMetaHash = sha256Hex(metaFetch.bytes);
  const compactMetaHash = sha256Hex(new TextEncoder().encode(JSON.stringify(metadataJson)));
  const prettyMetaHash = sha256Hex(new TextEncoder().encode(JSON.stringify(metadataJson, null, 2)));
  const targetMetaHash = normalizeHex(onChainIpMetadataHash);

  const metaMatchedMode =
    normalizeHex(canonicalMetaHash) === targetMetaHash
      ? 'canonical JSON (pinata.ts)'
      : normalizeHex(rawMetaHash) === targetMetaHash
      ? 'raw bytes'
      : normalizeHex(compactMetaHash) === targetMetaHash
      ? 'compact JSON'
      : normalizeHex(prettyMetaHash) === targetMetaHash
      ? 'pretty JSON (2-space)'
      : null;

  reportCheck(
    'IPFS Metadata SHA-256',
    metaMatchedMode !== null,
    metaMatchedMode
      ? `Matched via ${metaMatchedMode}: ${targetMetaHash} (fetched from ${metaFetch.sourceUrl})`
      : `Mismatch (canonical=${canonicalMetaHash}, raw=${rawMetaHash})`
  );

  // 2. Verify embedded forensicHash + ciphertextHash in Metadata JSON
  const metaForensicHash = findHashInJson(metadataJson, [
    'forensichash',
    'sha256forensichash',
    'plaintextsha256',
  ]);
  const metaCiphertextHash = findHashInJson(metadataJson, [
    'ciphertexthash',
    'encryptedsha256',
    'artifacthash',
  ]);

  if (metaForensicHash) {
    reportCheck(
      'Metadata forensicHash == On-Chain',
      normalizeHex(metaForensicHash) === normalizeHex(onChainForensicHash),
      metaForensicHash
    );
  } else {
    reportCheck(
      'Metadata forensicHash present',
      false,
      'No forensicHash field found in IPFS metadata JSON'
    );
  }

  if (metaCiphertextHash) {
    reportCheck(
      'Metadata ciphertextHash == On-Chain',
      normalizeHex(metaCiphertextHash) === normalizeHex(onChainCiphertextHash),
      metaCiphertextHash
    );
  } else {
    console.log(
      '[INFO] Metadata ciphertextHash: not embedded in metadata JSON (verifying raw IPFS artifact bytes next)'
    );
  }

  // 3. Fetch Encrypted Artifact from storagePointer & verify SHA-256 against on-chain ciphertextHash
  const artifactFetch = await fetchIpfsBytes(storagePointer);
  const computedCiphertextHash = sha256Hex(artifactFetch.bytes);
  reportCheck(
    'IPFS Encrypted Artifact SHA-256 == ciphertextHash',
    normalizeHex(computedCiphertextHash) === normalizeHex(onChainCiphertextHash),
    `${computedCiphertextHash} (${artifactFetch.bytes.byteLength} bytes from ${artifactFetch.sourceUrl})`
  );

  // 4. Optional: verify a local plaintext or encrypted file against on-chain hashes
  if (localFilePath) {
    const localBytes = new Uint8Array(await readFile(localFilePath));
    const localHash = sha256Hex(localBytes);
    const matchesForensic = normalizeHex(localHash) === normalizeHex(onChainForensicHash);
    const matchesCiphertext = normalizeHex(localHash) === normalizeHex(onChainCiphertextHash);
    reportCheck(
      `Local File (${localFilePath})`,
      matchesForensic || matchesCiphertext,
      matchesForensic
        ? `Matches on-chain forensicHash (${localHash})`
        : matchesCiphertext
        ? `Matches on-chain ciphertextHash (${localHash})`
        : `Hash ${localHash} matches neither forensicHash nor ciphertextHash`
    );
  }

  console.log('');
  if (allPassed) {
    console.log(
      `VERIFIED: Record #${onChainId} (${documentId}) passed all on-chain and IPFS integrity checks.`
    );
  } else {
    console.error(`FAILED: Record #${onChainId} (${documentId}) has one or more hash mismatches.`);
    process.exitCode = 1;
  }
}

const isDirectRun =
  Boolean(process.argv[1]) &&
  resolve(process.argv[1]).toLowerCase() ===
    resolve(fileURLToPath(import.meta.url)).toLowerCase();

if (isDirectRun) {
  main().catch((err) => {
    console.error('Verification error:', err);
    process.exitCode = 1;
  });
}
