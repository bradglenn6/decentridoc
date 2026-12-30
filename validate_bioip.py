#!/usr/bin/env python3
"""
Pre-anchor validation gate for DecentriDoc BioIP records (1.0.0-ir8536).
Checks:
  1. Intra-batch and manifest-level duplicate recordId, forensicHash, ciphertextHash, and payloadCid.
  2. Arbitrum One anchor fields (chainId 42161, BioIPRegistry contractAddress).
  3. Lifecycle rules for CREATE, AMEND, REVOKE, and KEY_ROTATE (including non-empty reason
     and manifest supersede/CID verification) + Draft 2020-12 JSON Schema validation.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

ARBITRUM_ONE_CHAIN_ID = 42161
BIOIP_REGISTRY_ADDRESS = "0x1c820680826583681b457bfd4702e2e1314f8c83"
CREATE_EVENT_TYPE = "CREATE"
NON_CREATE_EVENT_TYPES = {"AMEND", "REVOKE", "KEY_ROTATE"}
SUPPORTED_EVENT_TYPES = {CREATE_EVENT_TYPE} | NON_CREATE_EVENT_TYPES

HEX_32_RE = re.compile(r"^(0x)?[0-9a-fA-F]{64}$")
EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
CID_RE = re.compile(r"^(Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{58,})$")


@dataclass
class ValidationReport:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0


def clean_str(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def normalize_hex32(value: Any) -> str:
    cleaned = clean_str(value).lower()
    if not cleaned:
        return ""
    return cleaned[2:] if cleaned.startswith("0x") else cleaned


def load_json_records(path: Path) -> list[dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list) and all(isinstance(item, dict) for item in data):
        return data
    raise ValueError(f"{path} must contain a JSON object or an array of JSON objects.")


def is_valid_iso_datetime(value: Any) -> bool:
    text = clean_str(value)
    if not text or ("T" not in text and "t" not in text):
        return False
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00").replace("z", "+00:00"))
        return dt.tzinfo is not None
    except ValueError:
        return False


def validate_optional_json_schema(
    record: dict[str, Any], schema_path: Path, label: str, report: ValidationReport
) -> None:
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        report.warnings.append(
            f"[{label}] jsonschema not installed; skipped Draft 2020-12 schema check "
            "(install with: pip install jsonschema)."
        )
        return

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(record), key=lambda e: list(e.path)):
        loc = ".".join(str(p) for p in err.path) or "<root>"
        report.errors.append(f"[{label}] Schema violation at '{loc}': {err.message}")


def validate_record_structure(
    record: dict[str, Any], label: str, report: ValidationReport
) -> None:
    created_at = record.get("createdAt")
    if created_at is not None and not is_valid_iso_datetime(created_at):
        report.errors.append(
            f"[{label}] 'createdAt' must be an ISO-8601 date-time with timezone: {created_at!r}."
        )

    artifact = record.get("artifact")
    if isinstance(artifact, dict):
        for field_name in ("forensicHash", "ciphertextHash"):
            val = artifact.get(field_name)
            if val is not None and (not isinstance(val, str) or not HEX_32_RE.match(val)):
                report.errors.append(
                    f"[{label}] 'artifact.{field_name}' must be a 64-char hex string."
                )

        payload_cid = artifact.get("payloadCid")
        if payload_cid is None:
            report.warnings.append(
                f"[{label}] 'artifact.payloadCid' is missing (required once pinned)."
            )
        elif not isinstance(payload_cid, str) or not CID_RE.match(payload_cid):
            report.errors.append(
                f"[{label}] 'artifact.payloadCid' does not look like a valid CIDv0/CIDv1."
            )

    anchor = record.get("anchor")
    if isinstance(anchor, dict):
        chain_id = anchor.get("chainId")
        if chain_id != ARBITRUM_ONE_CHAIN_ID:
            report.errors.append(
                f"[{label}] 'anchor.chainId' must be {ARBITRUM_ONE_CHAIN_ID} (Arbitrum One); got {chain_id!r}."
            )

        contract = anchor.get("contractAddress")
        if not isinstance(contract, str) or not EVM_ADDR_RE.match(contract):
            report.errors.append(
                f"[{label}] 'anchor.contractAddress' must be a valid 0x-prefixed 20-byte EVM address."
            )
        elif contract.lower() != BIOIP_REGISTRY_ADDRESS.lower():
            report.errors.append(
                f"[{label}] 'anchor.contractAddress' ({contract}) does not match "
                f"expected BioIPRegistry ({BIOIP_REGISTRY_ADDRESS})."
            )


def validate_lifecycle_and_lineage(
    record: dict[str, Any],
    label: str,
    known_by_id: dict[str, dict[str, Any]],
    manifest_supplied: bool,
    report: ValidationReport,
) -> None:
    lifecycle = record.get("lifecycle")
    if not isinstance(lifecycle, dict):
        return

    rec_id = clean_str(record.get("recordId"))
    event_type = lifecycle.get("eventType")

    if event_type not in SUPPORTED_EVENT_TYPES:
        report.errors.append(
            f"[{label}] 'lifecycle.eventType' must be one of {sorted(SUPPORTED_EVENT_TYPES)}; got {event_type!r}."
        )
        return

    supersedes_id = clean_str(lifecycle.get("supersedesRecordId"))
    supersedes_cid = clean_str(lifecycle.get("supersedesCid"))
    reason = clean_str(lifecycle.get("reason"))

    if event_type == CREATE_EVENT_TYPE:
        if supersedes_id or supersedes_cid:
            report.warnings.append(
                f"[{label}] CREATE event should not set 'lifecycle.supersedesRecordId' or 'lifecycle.supersedesCid'."
            )
        return

    if not supersedes_id:
        report.errors.append(
            f"[{label}] {event_type} event requires non-empty 'lifecycle.supersedesRecordId'."
        )
    if not supersedes_cid:
        report.errors.append(
            f"[{label}] {event_type} event requires non-empty 'lifecycle.supersedesCid'."
        )
    if not reason:
        report.errors.append(
            f"[{label}] {event_type} event requires non-empty 'lifecycle.reason'."
        )

    if not supersedes_id:
        return

    if rec_id and supersedes_id == rec_id:
        report.errors.append(
            f"[{label}] 'lifecycle.supersedesRecordId' cannot reference itself ('{rec_id}')."
        )
        return

    target = known_by_id.get(supersedes_id)
    if target is None:
        if not manifest_supplied:
            report.warnings.append(
                f"[{label}] No --manifest provided; skipped existence and CID check "
                f"for superseded record '{supersedes_id}'."
            )
        else:
            report.errors.append(
                f"[{label}] 'lifecycle.supersedesRecordId' ('{supersedes_id}') was not found "
                "in manifest or preceding batch records."
            )
        return

    target_artifact = target.get("artifact")
    target_cid = (
        clean_str(target_artifact.get("payloadCid"))
        if isinstance(target_artifact, dict)
        else ""
    )
    if not target_cid:
        report.warnings.append(
            f"[{label}] Referenced record '{supersedes_id}' has no 'artifact.payloadCid' "
            "in manifest to cross-check against 'lifecycle.supersedesCid'."
        )
    elif supersedes_cid and target_cid != supersedes_cid:
        report.errors.append(
            f"[{label}] 'lifecycle.supersedesCid' ({supersedes_cid}) does not match "
            f"'{supersedes_id}' payloadCid ({target_cid})."
        )


def build_manifest_index(
    existing_manifest: list[dict[str, Any]],
    report: ValidationReport,
) -> tuple[
    dict[str, str],
    dict[str, str],
    dict[str, str],
    dict[str, str],
    dict[str, dict[str, Any]],
]:
    seen_ids: dict[str, str] = {}
    seen_forensic: dict[str, str] = {}
    seen_ciphertext: dict[str, str] = {}
    seen_cids: dict[str, str] = {}
    by_id: dict[str, dict[str, Any]] = {}

    for idx, rec in enumerate(existing_manifest):
        rec_id = clean_str(rec.get("recordId"))
        source = f"manifest:{rec_id}" if rec_id else f"manifest[{idx}]"
        if rec_id:
            if rec_id in by_id:
                report.warnings.append(
                    f"[manifest] Duplicate recordId '{rec_id}' appears multiple times in manifest."
                )
            else:
                seen_ids[rec_id] = "manifest"
                by_id[rec_id] = rec

        artifact = rec.get("artifact")
        if isinstance(artifact, dict):
            fhash = normalize_hex32(artifact.get("forensicHash"))
            if fhash:
                seen_forensic[fhash] = source
            chash = normalize_hex32(artifact.get("ciphertextHash"))
            if chash:
                seen_ciphertext[chash] = source
            cid = clean_str(artifact.get("payloadCid"))
            if cid:
                seen_cids[cid] = source

    return seen_ids, seen_forensic, seen_ciphertext, seen_cids, by_id


def check_duplicates(
    candidates: list[dict[str, Any]],
    seen_ids: dict[str, str],
    seen_forensic: dict[str, str],
    seen_ciphertext: dict[str, str],
    seen_cids: dict[str, str],
    report: ValidationReport,
) -> None:
    for idx, rec in enumerate(candidates):
        rec_id = clean_str(rec.get("recordId"))
        label = rec_id or f"candidate[{idx}]"

        if rec_id:
            if rec_id in seen_ids:
                report.errors.append(
                    f"[{label}] Duplicate recordId '{rec_id}' (already present in {seen_ids[rec_id]})."
                )
            else:
                seen_ids[rec_id] = f"candidate[{idx}]"

        artifact = rec.get("artifact")
        if isinstance(artifact, dict):
            lifecycle = rec.get("lifecycle")
            event_type = clean_str(lifecycle.get("eventType")) if isinstance(lifecycle, dict) else ""
            is_create = event_type == "CREATE"
            raw_fhash = clean_str(artifact.get("forensicHash"))
            norm_fhash = normalize_hex32(raw_fhash)
            if norm_fhash:
                if norm_fhash in seen_forensic and is_create:
                    report.errors.append(
                        f"[{label}] Duplicate forensicHash '{raw_fhash}' (collides with {seen_forensic[norm_fhash]})."
                    )
                else:
                    seen_forensic[norm_fhash] = f"candidate[{idx}]"

            raw_chash = clean_str(artifact.get("ciphertextHash"))
            norm_chash = normalize_hex32(raw_chash)
            if norm_chash:
                if norm_chash in seen_ciphertext:
                    report.errors.append(
                        f"[{label}] Duplicate ciphertextHash '{raw_chash}' (collides with {seen_ciphertext[norm_chash]})."
                    )
                else:
                    seen_ciphertext[norm_chash] = f"candidate[{idx}]"

            cid = clean_str(artifact.get("payloadCid"))
            if cid:
                if cid in seen_cids and is_create:
                    report.errors.append(
                        f"[{label}] Duplicate payloadCid '{cid}' (collides with {seen_cids[cid]})."
                    )
                else:
                    seen_cids[cid] = f"candidate[{idx}]"


def main() -> int:
    parser = argparse.ArgumentParser(description="Pre-anchor validator for DecentriDoc BioIP records.")
    parser.add_argument("--candidate", required=True, type=Path, help="Path to new BioIP record JSON (object or list).")
    parser.add_argument("--manifest", type=Path, help="Path to existing BioIP manifest JSON for duplicate and supersede checks.")
    parser.add_argument("--schema", type=Path, help="Path to decentridoc-ir8536.schema.json (Draft 2020-12).")
    parser.add_argument("--strict", action="store_true", help="Fail validation if any warnings are emitted.")
    args = parser.parse_args()

    report = ValidationReport()
    candidates = load_json_records(args.candidate)
    manifest_supplied = args.manifest is not None
    existing = load_json_records(args.manifest) if manifest_supplied else []

    seen_ids, seen_forensic, seen_ciphertext, seen_cids, known_by_id = build_manifest_index(
        existing, report
    )
    check_duplicates(candidates, seen_ids, seen_forensic, seen_ciphertext, seen_cids, report)

    for idx, rec in enumerate(candidates):
        rec_id = clean_str(rec.get("recordId"))
        label = rec_id or f"candidate[{idx}]"
        validate_record_structure(rec, label, report)
        validate_lifecycle_and_lineage(rec, label, known_by_id, manifest_supplied, report)
        if args.schema:
            validate_optional_json_schema(rec, args.schema, label, report)
        if rec_id and rec_id not in known_by_id:
            known_by_id[rec_id] = rec

    for warning in report.warnings:
        print(f"WARN:  {warning}")
    for error in report.errors:
        print(f"ERROR: {error}", file=sys.stderr)

    if report.ok and (not args.strict or not report.warnings):
        print(f"PASS: Validated {len(candidates)} candidate record(s) with 0 errors.")
        return 0

    print(
        f"FAIL: {len(report.errors)} error(s), {len(report.warnings)} warning(s).",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())