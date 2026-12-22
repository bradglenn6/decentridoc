import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import solc from 'solc';

async function main() {
  const sourcePath = resolve('contracts/BioIPRegistry.sol');
  const source = await readFile(sourcePath, 'utf8');

  const standardInput = {
    language: 'Solidity',
    sources: {
      'BioIPRegistry.sol': {
        content: source,
      },
    },
    settings: {
      viaIR: true,
      optimizer: {
        enabled: true,
        runs: 200,
      },
      outputSelection: {
        '*': {
          '*': ['abi', 'evm.bytecode.object'],
        },
      },
    },
  };

  await writeFile(
    'bioip-registry-standard-input.json',
    JSON.stringify(standardInput, null, 2),
    'utf8'
  );

  console.log('Wrote bioip-registry-standard-input.json');
  console.log('Exact solc version:', solc.version());
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
