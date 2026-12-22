import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import solc from 'solc';
import {
  createPublicClient,
  createWalletClient,
  formatEther,
  http,
  type Chain,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { arbitrum, arbitrumSepolia, base, baseSepolia } from 'viem/chains';
import 'dotenv/config';

const CHAINS: Record<string, { chain: Chain; defaultRpc: string; explorer: string }> = {
  base: {
    chain: base,
    defaultRpc: 'https://mainnet.base.org',
    explorer: 'https://basescan.org',
  },
  arbitrum: {
    chain: arbitrum,
    defaultRpc: 'https://arb1.arbitrum.io/rpc',
    explorer: 'https://arbiscan.io',
  },
  baseSepolia: {
    chain: baseSepolia,
    defaultRpc: 'https://sepolia.base.org',
    explorer: 'https://sepolia.basescan.org',
  },
  arbitrumSepolia: {
    chain: arbitrumSepolia,
    defaultRpc: 'https://sepolia-rollup.arbitrum.io/rpc',
    explorer: 'https://sepolia.arbiscan.io',
  },
};

function loadAccount() {
  const rawKey = process.env.WALLET_PRIVATE_KEY?.trim().replace(/^['"]|['"]$/g, '');
  if (!rawKey) throw new Error('Missing WALLET_PRIVATE_KEY in .env');
  const privateKey = (rawKey.startsWith('0x') ? rawKey : `0x${rawKey}`) as Hex;
  if (!/^0x[0-9a-fA-F]{64}$/.test(privateKey)) {
    throw new Error(`Invalid WALLET_PRIVATE_KEY format (got ${privateKey.length} chars).`);
  }
  return privateKeyToAccount(privateKey);
}

async function compileContract() {
  const sourcePath = resolve('contracts/BioIPRegistry.sol');
  const source = await readFile(sourcePath, 'utf8');

  const input = {
    language: 'Solidity',
    sources: { 'BioIPRegistry.sol': { content: source } },
    settings: {
      viaIR: true,
      optimizer: { enabled: true, runs: 200 },
      outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } },
    },
  };

  const output = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (output.errors || []).filter((e: any) => e.severity === 'error');
  if (errors.length > 0) {
    throw new Error(errors.map((e: any) => e.formattedMessage).join('\n'));
  }

  const compiled = output.contracts['BioIPRegistry.sol']['BioIPRegistry'];
  return {
    abi: compiled.abi,
    bytecode: `0x${compiled.evm.bytecode.object}` as Hex,
  };
}

async function deploy() {
  const chainArg = process.argv.find((a) => a.startsWith('--chain='))?.split('=')[1];
  const chainKey = chainArg || process.env.EVM_CHAIN || 'base';
  const target = CHAINS[chainKey];
  if (!target) {
    throw new Error(`Unsupported chain "${chainKey}". Use: ${Object.keys(CHAINS).join(', ')}`);
  }

  const account = loadAccount();
  const rpcUrl = process.env.EVM_RPC_URL || target.defaultRpc;
  const { abi, bytecode } = await compileContract();

  const publicClient = createPublicClient({ chain: target.chain, transport: http(rpcUrl) });
  const walletClient = createWalletClient({ account, chain: target.chain, transport: http(rpcUrl) });

  const balance = await publicClient.getBalance({ address: account.address });
  console.log(`Deploying BioIPRegistry to ${target.chain.name} (Chain ID ${target.chain.id})`);
  console.log(`Deployer      : ${account.address}`);
  console.log(`ETH Balance   : ${formatEther(balance)} ETH`);

  if (balance === 0n) {
    throw new Error(`Zero ETH balance on ${target.chain.name}. Fund ${account.address} for gas.`);
  }

  const txHash = await walletClient.deployContract({ abi, bytecode, account });
  console.log(`Deploy Tx     : ${txHash}`);

  const receipt = await publicClient.waitForTransactionReceipt({ hash: txHash });
  if (!receipt.contractAddress) {
    throw new Error('Deployment confirmed but contractAddress is missing.');
  }

  const artifact = {
    chainKey,
    chainId: target.chain.id,
    chainName: target.chain.name,
    contractAddress: receipt.contractAddress,
    deployer: account.address,
    deployTxHash: txHash,
    deployedAt: new Date().toISOString(),
    explorer: `${target.explorer}/address/${receipt.contractAddress}`,
    abi,
  };

  await writeFile('registry-deployment.json', JSON.stringify(artifact, null, 2), 'utf8');

  console.log('\nBioIPRegistry Deployed:');
  console.log(`Contract      : ${receipt.contractAddress}`);
  console.log(`Explorer      : ${artifact.explorer}`);
  console.log('Saved ABI & address to registry-deployment.json');
}

deploy().catch((err) => {
  console.error('Deployment failed:', err);
  process.exitCode = 1;
});