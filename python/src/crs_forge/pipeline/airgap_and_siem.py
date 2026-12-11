from __future__ import annotations

import hashlib
import json
import zipfile
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from crs_forge.bridge.guard_client import GuardClient
from crs_forge.pipeline.evidence_and_batch import verify_signed_evidence_pack
from crs_forge.pipeline.governance import inspect_signed_scope
from crs_forge.pipeline.patch_applier import read_audit_chain_anchor, sha256_file


@dataclass(frozen=True)
class AirgapVerificationResult:
    valid: bool
    exit_code: int
    bundle_id: str
    verified_files_count: int
    evidence_signature_valid: bool | None
    violations: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _escape_cef_header(val: str) -> str:
    return val.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _escape_cef_ext(val: str) -> str:
    return (
        val.replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def format_audit_entry_cef(entry: dict[str, Any], index: int) -> str:
    """Formats a single C++ Guard JSONL audit record as an ArcSight CEF v0 event."""
    rule_id = _escape_cef_header(str(entry.get("policy_rule_id") or entry.get("rule_id") or "RULE-00"))
    decision = str(entry.get("decision") or "DENY")
    operation = str(entry.get("operation") or "UNKNOWN_OP")
    name = _escape_cef_header(f"{decision}:{operation}")
    severity = "3" if decision == "ALLOW" else "8"

    ext_pairs = [
        f"cn1={int(index)}",
        "cn1Label=AuditSequence",
        f"rt={_escape_cef_ext(str(entry.get('timestamp_utc') or entry.get('request_timestamp_utc') or ''))}",
        f"cs1={_escape_cef_ext(str(entry.get('scope_id') or ''))}",
        "cs1Label=ScopeID",
        f"cs2={_escape_cef_ext(str(entry.get('correlation_id') or ''))}",
        "cs2Label=CorrelationID",
        f"suser={_escape_cef_ext(str(entry.get('operator_id') or ''))}",
        f"duser={_escape_cef_ext(str(entry.get('agent_id') or ''))}",
        f"filePath={_escape_cef_ext(str(entry.get('target') or ''))}",
        f"outcome={_escape_cef_ext(decision)}",
        f"reason={_escape_cef_ext(str(entry.get('deny_reason') or 'None'))}",
        f"cs3={_escape_cef_ext(str(entry.get('entry_hash') or entry.get('audit_entry_hash') or entry.get('hash') or ''))}",
        "cs3Label=AuditEntryHash",
    ]
    return f"CEF:0|CRS-Forge|CppGuardFFI|1.0|{rule_id}|{name}|{severity}|{' '.join(ext_pairs)}"


def export_audit_to_siem(
    *,
    audit_log_path: str | Path,
    trusted_public_keys: dict[str, str],
    output_format: str = "cef",
    since_index: int = 0,
) -> dict[str, Any]:
    """Verifies C++ Guard audit chain integrity and exports monotonic SIEM records from since_index."""
    fmt = output_format.strip().lower()
    if fmt not in {"cef", "ndjson"}:
        raise ValueError(f"Unsupported SIEM format: {output_format!r} (expected 'cef' or 'ndjson').")
    if since_index < 0:
        raise ValueError("since_index must be >= 0.")

    audit_path = Path(audit_log_path)
    with GuardClient(
        audit_log_path=audit_path,
        trusted_public_keys=trusted_public_keys,
    ) as guard:
        chain_status = guard.verify_audit_chain()

    if not chain_status.valid:
        raise ValueError(
            f"Refusing SIEM export: C++ Guard audit chain failed verification ({chain_status.error_detail})."
        )

    raw_lines: list[str] = []
    if audit_path.is_file():
        raw_lines = [
            ln.strip()
            for ln in audit_path.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]

    total_entries = len(raw_lines)
    selected = raw_lines[since_index:]
    formatted_records: list[str] = []

    for offset, line in enumerate(selected):
        seq_idx = since_index + offset
        entry = json.loads(line)
        if fmt == "cef":
            formatted_records.append(format_audit_entry_cef(entry, seq_idx))
        else:
            normalized = {
                "ecs.version": "8.11.0",
                "event.kind": "event",
                "event.category": ["iam", "intrusion_detection"],
                "event.sequence": seq_idx,
                "event.outcome": "success" if entry.get("decision") == "ALLOW" else "failure",
                "crs_forge": entry,
            }
            formatted_records.append(json.dumps(normalized, sort_keys=True))

    return {
        "format": fmt,
        "audit_chain_valid": True,
        "since_index": int(since_index),
        "next_cursor": total_entries,
        "exported_count": len(formatted_records),
        "payload": "\n".join(formatted_records) + ("\n" if formatted_records else ""),
    }


def pack_airgap_bundle(
    *,
    bundle_id: str,
    out_zip_path: str | Path,
    trusted_keys_path: str | Path,
    audit_log_path: str | Path,
    scope_file_path: str | Path | None = None,
    evidence_file_path: str | Path | None = None,
    patch_file_path: str | Path | None = None,
    keyring_policy_path: str | Path | None = None,
    operator_id: str = "airgap-packager@crs-forge.local",
) -> dict[str, Any]:
    """Creates a deterministic, SHA-256 manifest-verified .zip bundle for air-gapped transfer."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    tk_path = Path(trusted_keys_path)
    audit_path = Path(audit_log_path)

    if not tk_path.is_file():
        raise FileNotFoundError(f"trusted_keys_path not found: {tk_path}")

    candidates: list[tuple[str, Path]] = [("trusted_keys.json", tk_path)]
    if audit_path.is_file():
        candidates.append(("audit_log.jsonl", audit_path))
    if scope_file_path is not None:
        sp = Path(scope_file_path)
        if not sp.is_file():
            raise FileNotFoundError(f"scope_file_path not found: {sp}")
        candidates.append(("scope.signed.json", sp))
    if evidence_file_path is not None:
        ep = Path(evidence_file_path)
        if not ep.is_file():
            raise FileNotFoundError(f"evidence_file_path not found: {ep}")
        candidates.append(("evidence_pack.json", ep))
    if patch_file_path is not None:
        pp = Path(patch_file_path)
        if not pp.is_file():
            raise FileNotFoundError(f"patch_file_path not found: {pp}")
        candidates.append(("remediation.patch", pp))
    if keyring_policy_path is not None and Path(keyring_policy_path).is_file():
        candidates.append(("keyring_policy.json", Path(keyring_policy_path)))

    manifest_files: list[dict[str, Any]] = []
    file_bytes_map: dict[str, bytes] = {}
    for arcname, src_path in candidates:
        data = src_path.read_bytes()
        file_bytes_map[arcname] = data
        manifest_files.append(
            {
                "arcname": arcname,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size_bytes": len(data),
            }
        )

    manifest_doc: dict[str, Any] = {
        "schema_version": "1.0.0",
        "bundle_type": "CRS_FORGE_AIRGAP_TRANSFER_BUNDLE",
        "bundle_id": bundle_id,
        "packed_at_utc": now_utc,
        "packed_by": operator_id,
        "audit_chain_anchor": read_audit_chain_anchor(audit_path),
        "files": manifest_files,
    }
    manifest_bytes = json.dumps(manifest_doc, indent=2, sort_keys=True).encode("utf-8")

    out_path = Path(out_zip_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fixed_dt = (2026, 1, 1, 0, 0, 0)
    with zipfile.ZipFile(out_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        m_info = zipfile.ZipInfo("manifest.json", date_time=fixed_dt)
        zf.writestr(m_info, manifest_bytes)
        for arcname, data in file_bytes_map.items():
            z_info = zipfile.ZipInfo(arcname, date_time=fixed_dt)
            zf.writestr(z_info, data)

    return {
        "status": "AIRGAP_BUNDLE_PACKED",
        "bundle_id": bundle_id,
        "out": out_path.as_posix(),
        "bundle_sha256": sha256_file(out_path),
        "packaged_files": [f["arcname"] for f in manifest_files],
    }


def verify_airgap_bundle(
    *,
    bundle_zip_path: str | Path,
) -> AirgapVerificationResult:
    """Verifies an air-gapped .zip bundle offline against Zip-Slip, SHA-256 manifest, and ECDSA signatures."""
    zip_path = Path(bundle_zip_path)
    if not zip_path.is_file():
        return AirgapVerificationResult(
            valid=False,
            exit_code=1,
            bundle_id="unknown",
            verified_files_count=0,
            evidence_signature_valid=None,
            violations=[f"Air-gap bundle not found: {zip_path.as_posix()}"],
        )

    violations: list[str] = []
    bundle_id = "unknown"
    verified_count = 0
    evidence_sig_valid: bool | None = None

    with zipfile.ZipFile(zip_path, mode="r") as zf:
        names = zf.namelist()
        for member in names:
            if member.startswith("/") or member.startswith("\\") or ".." in Path(member).parts:
                violations.append(f"ZIP_SLIP_PATH_VIOLATION: unsafe member {member!r}")

        if "manifest.json" not in names:
            return AirgapVerificationResult(
                valid=False,
                exit_code=1,
                bundle_id=bundle_id,
                verified_files_count=0,
                evidence_signature_valid=None,
                violations=violations + ["Missing manifest.json inside air-gap archive."],
            )

        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        bundle_id = str(manifest.get("bundle_id", "unknown"))
        expected_files = manifest.get("files") or []

        for entry in expected_files:
            arcname = str(entry["arcname"])
            expected_sha = str(entry["sha256"])
            expected_size = int(entry["size_bytes"])
            if arcname not in names:
                violations.append(f"MISSING_ARCHIVED_FILE: {arcname}")
                continue
            raw = zf.read(arcname)
            actual_sha = hashlib.sha256(raw).hexdigest()
            if len(raw) != expected_size or actual_sha != expected_sha:
                violations.append(
                    f"ARCHIVE_HASH_MISMATCH ({arcname}): expected {expected_sha[:16]}..., got {actual_sha[:16]}..."
                )
            else:
                verified_count += 1

        if "evidence_pack.json" in names and "trusted_keys.json" in names:
            ev_doc = json.loads(zf.read("evidence_pack.json").decode("utf-8"))
            tk_doc = json.loads(zf.read("trusted_keys.json").decode("utf-8"))
            ev_res = verify_signed_evidence_pack(
                evidence_doc=ev_doc,
                trusted_public_keys=tk_doc,
            )
            evidence_sig_valid = bool(ev_res.valid)
            if not ev_res.valid:
                violations.append(f"EVIDENCE_SIGNATURE_INVALID: {ev_res.reason}")

    valid = len(violations) == 0
    return AirgapVerificationResult(
        valid=valid,
        exit_code=0 if valid else 1,
        bundle_id=bundle_id,
        verified_files_count=verified_count,
        evidence_signature_valid=evidence_sig_valid,
        violations=violations,
    )


def build_scope_renewal_proposal(
    *,
    raw_scope_json: str,
    trusted_public_keys: dict[str, str],
    audit_log_path: str | Path,
    new_scope_id: str | None = None,
    ttl_days: int = 30,
    eval_epoch_seconds: int | None = None,
    enforce_secret_exclusions: bool = True,
) -> dict[str, Any]:
    """Validates an existing scope via C++ Guard and emits an unsigned least-privilege renewal proposal."""
    if ttl_days <= 0 or ttl_days > 365:
        raise ValueError("ttl_days must be between 1 and 365.")

    now_epoch = (
        int(eval_epoch_seconds)
        if eval_epoch_seconds is not None
        else int(datetime.now(timezone.utc).timestamp())
    )
    gov = inspect_signed_scope(
        raw_scope_json=raw_scope_json,
        trusted_public_keys=trusted_public_keys,
        audit_log_path=audit_log_path,
        eval_epoch_seconds=now_epoch,
    )
    if not gov.valid:
        raise ValueError(
            f"Cannot propose renewal for invalid/unauthorized parent scope: {gov.guard_reason}"
        )

    parent_doc = json.loads(raw_scope_json)
    now_dt = datetime.fromtimestamp(now_epoch, tz=timezone.utc)
    until_dt = now_dt + timedelta(days=int(ttl_days))
    date_tag = now_dt.strftime("%Y%m%d")
    resolved_new_id = new_scope_id or f"{gov.scope_id}-renew-{date_tag}"

    hardening_notes: list[str] = []
    exclusions = [str(x) for x in parent_doc.get("excluded_targets", [])]
    if enforce_secret_exclusions and not exclusions and gov.allowed_targets:
        base_target = gov.allowed_targets[0].rstrip("/")
        exclusions = [f"{base_target}/.env", f"{base_target}/secrets"]
        hardening_notes.append("Injected default .env and secrets path exclusions.")

    proposed_scope: dict[str, Any] = {
        k: v for k, v in parent_doc.items() if k != "signature"
    }
    proposed_scope["scope_id"] = resolved_new_id
    proposed_scope["valid_from_utc"] = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    proposed_scope["valid_until_utc"] = until_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    proposed_scope["excluded_targets"] = exclusions

    if isinstance(proposed_scope.get("constraints"), dict):
        if proposed_scope["constraints"].get("allow_network_egress"):
            hardening_notes.append("Reset constraints.allow_network_egress to False.")
        proposed_scope["constraints"]["allow_network_egress"] = False
    else:
        proposed_scope["allow_network_egress"] = False

    return {
        "schema_version": "1.0.0",
        "proposal_type": "CRS_FORGE_SCOPE_RENEWAL_PROPOSAL",
        "parent_scope_id": gov.scope_id,
        "proposed_scope_id": resolved_new_id,
        "ttl_days": int(ttl_days),
        "requires_human_ecdsa_signature": True,
        "hardening_applied": hardening_notes,
        "proposed_scope": proposed_scope,
    }