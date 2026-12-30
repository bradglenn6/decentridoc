export type LifecycleStatus = "VERIFIED" | "AMENDED" | "KEY_ROTATED" | "REVOKED" | "PENDING_ANCHOR";

export interface ProvenanceRecord {
  documentId: string;
  artifact: {
    title: string;
    forensicHash: string;
    payloadCid?: string;
    signatureAlg?: string; // e.g., "ML-DSA-65"
  };
  lifecycle: {
    status: LifecycleStatus;
  };
  anchor: {
    chainId: number; // 42161 for Arbitrum One
    contractAddress: string;
    blockNumber?: number;
    txHash?: string;
    timestamp?: string; // ISO-8601
  };
}

export interface FormatOptions {
  mode: "draft" | "prod";
  arbiscanBase?: string;
  ipfsGateway?: string;
}

const truncate = (val: string, head = 6, tail = 4): string =>
  val.length <= head + tail + 3 ? val : `${val.slice(0, head)}…${val.slice(-tail)}`;

const formatUtc = (iso: string): string => {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) throw new Error(`Invalid timestamp: ${iso}`);
  return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
};

export function validateRecords(records: ProvenanceRecord[], mode: "draft" | "prod"): void {
  const seenIds = new Set<string>();
  const errors: string[] = [];

  for (const r of records) {
    if (!r.documentId?.trim()) errors.push("Missing documentId");
    if (seenIds.has(r.documentId)) errors.push(`Duplicate documentId: ${r.documentId}`);
    seenIds.add(r.documentId);

    if (r.anchor.chainId !== 42161) {
      errors.push(`${r.documentId}: expected Arbitrum One chainId 42161, got ${r.anchor.chainId}`);
    }

    if (mode === "prod") {
      if (!r.artifact.payloadCid) errors.push(`${r.documentId}: missing payloadCid`);
      if (!r.anchor.blockNumber) errors.push(`${r.documentId}: missing blockNumber`);
      if (!r.anchor.txHash) errors.push(`${r.documentId}: missing txHash`);
      if (!r.anchor.timestamp) errors.push(`${r.documentId}: missing timestamp`);
    }
  }

  if (errors.length > 0) {
    throw new Error(`Provenance validation failed:\n- ${errors.join("\n- ")}`);
  }
}

export function formatMarkdownTable(
  records: ProvenanceRecord[],
  opts: FormatOptions = { mode: "prod" }
): string {
  const arbiscan = opts.arbiscanBase ?? "https://arbiscan.io/tx";
  const gateway = opts.ipfsGateway ?? "https://gateway.pinata.cloud/ipfs";

  validateRecords(records, opts.mode);

  const sorted = [...records].sort((a, b) => a.documentId.localeCompare(b.documentId));

  const header = [
    "| Document ID | Artifact | Forensic Hash | IPFS CID | Arbitrum Anchor | Timestamp (UTC) | Status |",
    "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
  ];

  const rows = sorted.map((r) => {
    const hash = `\`${truncate(r.artifact.forensicHash)}\``;
    const cid = r.artifact.payloadCid
      ? `[\`${truncate(r.artifact.payloadCid, 6, 4)}\`](${gateway}/${r.artifact.payloadCid})`
      : "_Pending Pin_";
    const anchor =
      r.anchor.blockNumber && r.anchor.txHash
        ? `Block #${r.anchor.blockNumber} ([\`${truncate(r.anchor.txHash)}\`](${arbiscan}/${r.anchor.txHash}))`
        : "_Pending Anchor_";
    const ts = r.anchor.timestamp ? formatUtc(r.anchor.timestamp) : "—";

    return `| \`${r.documentId}\` | ${r.artifact.title} | ${hash} | ${cid} | ${anchor} | ${ts} | **${r.lifecycle.status}** |`;
  });

  return [...header, ...rows].join("\n");
}