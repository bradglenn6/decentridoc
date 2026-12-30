# DecentriDoc

Post-quantum verifiable BioIP provenance and on-chain anchoring powered by **NIST IR 8536** schema validation, **ML-DSA-65** signatures, **ChaCha20-Poly1305** encrypted artifacts on IPFS, and **Arbitrum One** (`BioIPRegistry`).

## Repository Structure

- `anchor-evm.ts` — Pre-flight checks, local `AMEND` env validation, NIST IR 8536 + ML-DSA-65 self-verification, IPFS pinning, and `anchorBioIP` transaction broadcast.
- `scripts/pinata.ts` — Canonical JSON serialization (`canonicalizeJson`), SHA-256 hashing, and Pinata IPFS pinning.
- `scripts/verify-bioip.ts` — End-to-end verification of on-chain `BioIPRegistry` records against IPFS metadata and ML-DSA-65 signatures.
- `schemas/` — NIST IR 8536 JSON Schema definitions.
- `registry-deployment.json` — Deployed `BioIPRegistry` contract address, ABI, and chain configuration.

## Quick Start

### 1. Dry-Run (No Pinata Upload, No Transaction)

```powershell
npx tsx anchor-evm.ts ./test-bioip.enc --dry-run