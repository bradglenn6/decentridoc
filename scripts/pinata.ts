import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import Ajv2020 from "ajv/dist/2020";
import addFormats from "ajv-formats";

const PINATA_API_BASE = "https://api.pinata.cloud";

// Load and compile NIST IR 8536 schema once at module load
const schemaPath = path.resolve(
  process.cwd(),
  "schemas",
  "decentridoc-ir8536.schema.json"
);
const ir8536Schema = JSON.parse(fs.readFileSync(schemaPath, "utf-8"));

const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false });
addFormats(ajv);
const validateSchema = ajv.compile(ir8536Schema);

export function assertValidIr8536Manifest(manifest: unknown): void {
  const valid = validateSchema(manifest);
  if (!valid) {
    const details = (validateSchema.errors ?? [])
      .map((err) => `  - ${err.instancePath || "(root)"}: ${err.message}`)
      .join("\n");
    throw new Error(
      `NIST IR 8536 manifest validation failed — aborting IPFS pin:\n${details}`
    );
  }
}

export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value as Record<string, unknown>).sort();
  const entries = keys.map(
    (k) =>
      `${JSON.stringify(k)}:${canonicalizeJson(
        (value as Record<string, unknown>)[k]
      )}`
  );
  return `{${entries.join(",")}}`;
}

export function sha256Hex(data: string | Buffer | Uint8Array): `0x${string}` {
  const hash = crypto.createHash("sha256").update(data).digest("hex");
  return `0x${hash}`;
}

function getPinataJwt(): string {
  const jwt = process.env.PINATA_JWT;
  if (!jwt) {
    throw new Error("Missing PINATA_JWT in environment (.env).");
  }
  return jwt;
}

export async function pinFileToIpfs(
  filePath: string,
  name?: string
): Promise<{ cid: string; uri: string; ciphertextHash: `0x${string}` }> {
  const bytes = fs.readFileSync(filePath);
  const ciphertextHash = sha256Hex(bytes);
  const fileName = name ?? path.basename(filePath);

  const form = new FormData();
  form.append("file", new Blob([bytes]), fileName);
  form.append("pinataMetadata", JSON.stringify({ name: fileName }));
  form.append("pinataOptions", JSON.stringify({ cidVersion: 1 }));

  const res = await fetch(`${PINATA_API_BASE}/pinning/pinFileToIPFS`, {
    method: "POST",
    headers: { Authorization: `Bearer ${getPinataJwt()}` },
    body: form,
  });

  if (!res.ok) {
    throw new Error(`Pinata pinFileToIPFS failed (${res.status}): ${await res.text()}`);
  }

  const data = (await res.json()) as { IpfsHash: string };
  return {
    cid: data.IpfsHash,
    uri: `ipfs://${data.IpfsHash}`,
    ciphertextHash,
  };
}

export async function pinBioIpMetadata(
  metadata: Record<string, unknown>,
  options?: { dryRun?: boolean; name?: string }
): Promise<{ cid: string; uri: string; manifestHash: `0x${string}` }> {
  // 1. Fail fast if the manifest violates NIST IR 8536 rules
  assertValidIr8536Manifest(metadata);

  // 2. Canonicalize and hash
  const canonical = canonicalizeJson(metadata);
  const manifestHash = sha256Hex(canonical);

  if (options?.dryRun) {
    return {
      cid: "DRY_RUN_CID",
      uri: "ipfs://DRY_RUN_CID",
      manifestHash,
    };
  }

  // 3. Pin JSON to Pinata
  const pinName =
    options?.name ??
    (typeof metadata.recordId === "string"
      ? `${metadata.recordId}.json`
      : "decentridoc-manifest.json");

  const res = await fetch(`${PINATA_API_BASE}/pinning/pinJSONToIPFS`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${getPinataJwt()}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      pinataMetadata: { name: pinName },
      pinataOptions: { cidVersion: 1 },
      pinataContent: JSON.parse(canonical),
    }),
  });

  if (!res.ok) {
    throw new Error(`Pinata pinJSONToIPFS failed (${res.status}): ${await res.text()}`);
  }

  const data = (await res.json()) as { IpfsHash: string };
  return {
    cid: data.IpfsHash,
    uri: `ipfs://${data.IpfsHash}`,
    manifestHash,
  };
}
