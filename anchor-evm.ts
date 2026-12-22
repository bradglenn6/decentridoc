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
import 'dotenv/config';
import { pinBioIpMetadata, pinFileToIpfs, sha256Hex } from './pinata';

const CHAINS: Record<string, { chain: Chain; defaultRpc: string; explorer: string }> = {
  base: { chain: base, defaultRpc: 'https://mainnet.base.org', explorer: 'https://basescan.org' },
  arbitrum: { chain: arbitrum, defaultRpc: 'https://arb1.arbitrum.io/rpc', explorer: 'https://arbiscan.io' },
  baseSepolia: { chain: baseSepolia, defaultRpc: 'https://sepolia.base.org', explorer: 'https://sepolia.basescan.org' },
  arbitrumSepolia: { chain: arbitrumSepolia, defaultRpc: 'https://sepolia-rollup.arbitrum.io/rpc', explorer: 'https://sepolia.arbiscan.io' },
};

function parseCliArgs() {
  const args = process.argv.slice(2);
  const dryRun = args.includes('--dry-run');
  const artifactPath = args.find((a) => !a.startsWith('--')) || process.env.BIOIP_FILE_PATH;
  if (!artifactPath) {
    throw new Error('Pass an encrypted BioIP file path: npx tsx anchor-evm.ts ./file.enc [--dry-run]');
  }
  return { dryRun, artifactPath };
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
  const documentId = process.env.BIOIP_DOCUMENT_ID || 'ddoc-2026-evm-001';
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

  console.log(`${target.chain.name} Pre-Flight Check:`);
  console.log(`Mode          : ${dryRun ? 'DRY-RUN (no tx broadcast)' : 'LIVE'}`);
  console.log(`Wallet        : ${account.address}`);
  console.log(`Chain ID      : ${chainId}`);
  console.log(`Registry      : ${registryAddress}`);
  console.log(`ETH Balance   : ${formatEther(balanceWei)} ETH`);
  console.log(`Gas Price     : ${formatGwei(gasPriceWei)} Gwei`);

  if (!dryRun && balanceWei === 0n) {
    throw new Error(`Zero ETH balance on ${target.chain.name}. Fund ${account.address} or use --dry-run.`);
  }

  // 2. Pin encrypted BioIP file via existing pinata.ts
  const pinnedFile = await pinFileToIpfs(artifactPath, `${documentId}-artifact`);
  console.log('\nPinned Encrypted Artifact to IPFS:');
  console.log(`Storage URI   : ${pinnedFile.uri}`);
  console.log(`Cipher Hash   : ${pinnedFile.hash}`);

  // 3. Build & canonically hash BioIP payload
  const decentriDocPayload = {
    schema: 'decentridoc.bioip.v1',
    documentId,
    title: 'Verified DecentriDoc BioIP Record',
    creator: account.address,
    createdAt: new Date().toISOString(),
    storagePointer: pinnedFile.uri,
    ciphertextHash: pinnedFile.hash,
    encryption: 'ChaCha20-Poly1305',
    licensing: {
      nonCommercialAllowed,
      commercialRevShareBps,
    },
  };

  const forensicHash = sha256Hex(decentriDocPayload);

  // 4. Pin IPA & NFT metadata JSON via existing pinata.ts
  const ipaMetadata = {
    name: decentriDocPayload.title,
    description: `Anchored DecentriDoc BioIP asset on ${target.chain.name}.`,
    image: 'https://zrolabz.com/assets/decentridoc-badge.png',
    attributes: [
      { trait_type: 'Protocol', value: 'DecentriDoc' },
      { trait_type: 'Forensic Hash', value: forensicHash },
      { trait_type: 'Ciphertext Hash', value: pinnedFile.hash },
      { trait_type: 'Storage Pointer', value: pinnedFile.uri },
      { trait_type: 'Encryption', value: decentriDocPayload.encryption },
      { trait_type: 'Commercial RevShare (bps)', value: commercialRevShareBps },
    ],
  };

  const nftMetadata = {
    name: `DecentriDoc #${documentId}`,
    description: 'BioIP provenance record anchored via ZeroLabz DecentriDoc.',
    image: ipaMetadata.image,
  };

  const pinned = await pinBioIpMetadata(ipaMetadata, nftMetadata, documentId);
  console.log('\nPinned Metadata to IPFS:');
  console.log(`IPA URI       : ${pinned.ipMetadataURI}`);
  console.log(`IPA Hash      : ${pinned.ipMetadataHash}`);
  console.log(`Forensic Hash : ${forensicHash}`);

  if (dryRun) {
    console.log('\nDry-Run Complete — No transaction sent.');
    return;
  }

  // 5. Simulate & broadcast anchorBioIP
  const { request } = await publicClient.simulateContract({
    address: registryAddress,
    abi: deployment.abi,
    functionName: 'anchorBioIP',
    account,
    args: [
      documentId,
      forensicHash,
      pinnedFile.hash,
      pinned.ipMetadataHash,
      pinnedFile.uri,
      pinned.ipMetadataURI,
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
        recordId = String((decoded.args as any).recordId);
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