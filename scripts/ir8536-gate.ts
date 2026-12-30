import fs from "node:fs";
import path from "node:path";
import Ajv2020, { type ErrorObject } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { canonicalizeJson, sha256Hex } from "./pinata.js";

export interface PqcSignatureEnvelope {
  algorithm: "ML-DSA-65";
  keyId: string;
  publicKeyHex: string;
  signatureHex: string;
  signedAt: string;
  context?: string; // Optional domain-separation string (<= 255 bytes)
}

export interface Ir8536Manifest {
  [key: string]: unknown;
  pqcSignature: PqcSignatureEnvelope;
}

export interface PreAnchorGateResult {
  canonicalPayload: string;
  manifestHashHex: string;
  keyId: string;
  algorithm: "ML-DSA-65";
}

export class PreAnchorValidationError extends Error {
  constructor(
    public readonly stage: "SCHEMA" | "CANONICALIZE" | "PQC_SIGNATURE",
    message: string,
    public readonly details?: unknown
  ) {
    super(`[PRE-ANCHOR GATE:${stage}] ${message}`);
    this.name = "PreAnchorValidationError";
  }
}

// Compile schema once at module load
const ajv = new Ajv2020({
  allErrors: true,
  strict: true,
});
addFormats(ajv);

const SCHEMA_PATH = path.resolve(
  process.cwd(),
  "schemas",
  "decentridoc-ir8536.schema.json"
);

const rawSchema = JSON.parse(fs.readFileSync(SCHEMA_PATH, "utf-8"));
const validateIr8536 = ajv.compile<Ir8536Manifest>(rawSchema);

function formatAjvErrors(errors: ErrorObject[] | null | undefined): string {
  if (!errors || errors.length === 0) return "Unknown schema validation error.";
  return errors
    .map((err) => `${err.instancePath || "/"} ${err.message ?? "invalid"}`)
    .join("; ");
}

function hexToBytes(hex: string, fieldName: string): Uint8Array {
  const normalized = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]+$/.test(normalized) || normalized.length % 2 !== 0) {
    throw new PreAnchorValidationError(
      "PQC_SIGNATURE",
      `Invalid hex encoding for ${fieldName}.`
    );
  }
  return Uint8Array.from(Buffer.from(normalized, "hex"));
}

/**
 * Fail-fast gate executed before IPFS pinning or Arbitrum One submission.
 * Throws PreAnchorValidationError on any schema, digest, or ML-DSA-65 failure.
 */
export function runPreAnchorGate(
  manifest: unknown,
  options?: {
    /** Optional allowlist of trusted ML-DSA-65 public key hex strings */
    trustedPublicKeysHex?: string[];
  }
): PreAnchorGateResult {
  // Stage 1: Ajv Draft 2020-12 NIST IR 8536 schema validation
  if (!validateIr8536(manifest)) {
    throw new PreAnchorValidationError(
      "SCHEMA",
      formatAjvErrors(validateIr8536.errors),
      validateIr8536.errors
    );
  }

  // Stage 2: Canonicalize payload WITHOUT the signature envelope so signing
  // and verification operate on identical deterministic bytes.
  const { pqcSignature, ...unsignedManifest } = manifest;

  let canonicalPayload: string;
  let manifestHashHex: string;
  try {
    canonicalPayload = canonicalizeJson(unsignedManifest);
    manifestHashHex = sha256Hex(canonicalPayload);
  } catch (err) {
    throw new PreAnchorValidationError(
      "CANONICALIZE",
      err instanceof Error ? err.message : "Failed to canonicalize manifest."
    );
  }

  // Stage 3: Verify ML-DSA-65 signature over the canonical payload bytes
  if (!pqcSignature || pqcSignature.algorithm !== "ML-DSA-65") {
    throw new PreAnchorValidationError(
      "PQC_SIGNATURE",
      `Unsupported or missing signature algorithm: ${String(pqcSignature?.algorithm)}`
    );
  }

  if (options?.trustedPublicKeysHex?.length) {
    const allowed = new Set(
      options.trustedPublicKeysHex.map((k) => k.toLowerCase().replace(/^0x/, ""))
    );
    const provided = pqcSignature.publicKeyHex.toLowerCase().replace(/^0x/, "");
    if (!allowed.has(provided)) {
      throw new PreAnchorValidationError(
        "PQC_SIGNATURE",
        `Signer public key (keyId=${pqcSignature.keyId}) is not in trustedPublicKeysHex allowlist.`
      );
    }
  }

  const publicKeyBytes = hexToBytes(pqcSignature.publicKeyHex, "publicKeyHex");
  const signatureBytes = hexToBytes(pqcSignature.signatureHex, "signatureHex");
  const messageBytes = new TextEncoder().encode(canonicalPayload);

  const verifyOpts = pqcSignature.context
    ? { context: new TextEncoder().encode(pqcSignature.context) }
    : undefined;

  // @noble/post-quantum/ml-dsa verify argument order: (signature, message, publicKey)
  const isValid = ml_dsa65.verify(
    signatureBytes,
    messageBytes,
    publicKeyBytes,
    verifyOpts
  );

  if (!isValid) {
    throw new PreAnchorValidationError(
      "PQC_SIGNATURE",
      `ML-DSA-65 verification failed for keyId=${pqcSignature.keyId} (digest=${manifestHashHex}).`
    );
  }

  return {
    canonicalPayload,
    manifestHashHex,
    keyId: pqcSignature.keyId,
    algorithm: "ML-DSA-65",
  };
}