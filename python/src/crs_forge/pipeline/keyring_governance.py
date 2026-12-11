from __future__ import annotations

import base64
import json
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crs_forge.bridge.guard_client import GuardClient
from crs_forge.pipeline.attestation_ledger import AttestationStore
from crs_forge.pipeline.governance import inspect_signed_scope
from crs_forge.pipeline.patch_applier import read_audit_chain_anchor


@dataclass(frozen=True)
class KeyRotationResult:
    new_key_id: str
    private_key_path: str
    trusted_keys_path: str
    retired_key_id: str | None
    active_key_ids: list[str]
    revoked_key_ids: list[str]
    rotated_at_utc: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SecurityPostureReport:
    posture_status: str  # "COMPLIANT" | "ATTENTION_REQUIRED" | "NON_COMPLIANT"
    posture_score: int
    evaluated_at_utc: str
    audit_chain_valid: bool
    audit_chain_detail: str
    audit_entry_count: int
    active_key_ids: list[str]
    revoked_key_ids: list[str]
    scope_governance: dict[str, Any] | None
    campaign_metrics: dict[str, int]
    release_metrics: dict[str, int]
    findings_and_recommendations: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _load_json_dict(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return {}
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def _load_revocation_policy(policy_path: Path | None) -> dict[str, Any]:
    if policy_path is None or not policy_path.is_file():
        return {"schema_version": "1.0.0", "revoked_keys": {}}
    doc = _load_json_dict(policy_path)
    doc.setdefault("schema_version", "1.0.0")
    doc.setdefault("revoked_keys", {})
    return doc


def revoke_signing_key(
    *,
    key_id: str,
    trusted_keys_path: str | Path,
    policy_path: str | Path = "logs/keyring_policy.json",
    reason: str = "OPERATOR_REVOKED",
    operator_id: str = "security-admin@crs-forge.local",
) -> dict[str, Any]:
    """Removes key_id from active trusted_keys.json and records an immutable revocation entry."""
    tk_path = Path(trusted_keys_path)
    pol_path = Path(policy_path)
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    trusted_keys = {str(k): str(v) for k, v in _load_json_dict(tk_path).items()}
    removed_pub = trusted_keys.pop(key_id, None)
    tk_path.parent.mkdir(parents=True, exist_ok=True)
    tk_path.write_text(json.dumps(trusted_keys, indent=2, sort_keys=True), encoding="utf-8")

    policy = _load_revocation_policy(pol_path)
    policy["revoked_keys"][key_id] = {
        "key_id": key_id,
        "revoked_at_utc": now_utc,
        "revoked_by": operator_id,
        "reason": reason,
        "was_present_in_trusted_keys": removed_pub is not None,
    }
    pol_path.parent.mkdir(parents=True, exist_ok=True)
    pol_path.write_text(json.dumps(policy, indent=2, sort_keys=True), encoding="utf-8")

    return {
        "status": "KEY_REVOKED",
        "key_id": key_id,
        "revoked_at_utc": now_utc,
        "active_key_ids": sorted(trusted_keys.keys()),
        "revoked_key_ids": sorted(policy["revoked_keys"].keys()),
    }


def rotate_signing_key(
    *,
    new_key_id: str,
    private_key_out: str | Path,
    trusted_keys_path: str | Path,
    retire_key_id: str | None = None,
    retire_reason: str = "SCHEDULED_KEY_ROTATION",
    policy_path: str | Path = "logs/keyring_policy.json",
    operator_id: str = "security-admin@crs-forge.local",
) -> KeyRotationResult:
    """Generates a new ECDSA P-256 signing key, registers it, and optionally revokes an old key."""
    if not new_key_id.strip():
        raise ValueError("new_key_id must be non-empty.")

    pol_path = Path(policy_path)
    existing_policy = _load_revocation_policy(pol_path)
    if new_key_id in existing_policy.get("revoked_keys", {}):
        raise ValueError(f"Refusing to reuse previously revoked key_id: {new_key_id!r}")

    priv_path = Path(private_key_out)
    tk_path = Path(trusted_keys_path)
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    private_key = ec.generate_private_key(ec.SECP256R1())
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_b64 = base64.b64encode(pub_der).decode("ascii")

    priv_path.parent.mkdir(parents=True, exist_ok=True)
    priv_path.write_bytes(priv_pem)

    trusted_keys = {str(k): str(v) for k, v in _load_json_dict(tk_path).items()}
    trusted_keys[new_key_id] = pub_b64
    tk_path.parent.mkdir(parents=True, exist_ok=True)
    tk_path.write_text(json.dumps(trusted_keys, indent=2, sort_keys=True), encoding="utf-8")

    if retire_key_id and retire_key_id != new_key_id:
        revoke_signing_key(
            key_id=retire_key_id,
            trusted_keys_path=tk_path,
            policy_path=pol_path,
            reason=retire_reason,
            operator_id=operator_id,
        )
        trusted_keys = {str(k): str(v) for k, v in _load_json_dict(tk_path).items()}

    final_policy = _load_revocation_policy(pol_path)
    return KeyRotationResult(
        new_key_id=new_key_id,
        private_key_path=priv_path.as_posix(),
        trusted_keys_path=tk_path.as_posix(),
        retired_key_id=retire_key_id,
        active_key_ids=sorted(trusted_keys.keys()),
        revoked_key_ids=sorted(final_policy.get("revoked_keys", {}).keys()),
        rotated_at_utc=now_utc,
    )


def _summarize_campaign_db(db_path: Path) -> dict[str, int]:
    metrics = {
        "total_campaigns": 0,
        "completed_campaigns": 0,
        "denied_or_partial_campaigns": 0,
        "total_staged_patches": 0,
        "total_verified_patches": 0,
    }
    if not db_path.is_file():
        return metrics

    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        tbl = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='campaigns'"
        ).fetchone()
        if tbl is None:
            return metrics
        rows = conn.execute(
            "SELECT status, staged_patches_count, verified_patches_count FROM campaigns"
        ).fetchall()
        metrics["total_campaigns"] = len(rows)
        for r in rows:
            st = str(r["status"] or "")
            if st == "COMPLETED":
                metrics["completed_campaigns"] += 1
            else:
                metrics["denied_or_partial_campaigns"] += 1
            metrics["total_staged_patches"] += int(r["staged_patches_count"] or 0)
            metrics["total_verified_patches"] += int(r["verified_patches_count"] or 0)
    return metrics


def generate_compliance_posture_report(
    *,
    trusted_public_keys: dict[str, str],
    audit_log_path: str | Path,
    db_path: str | Path = "logs/campaigns.sqlite3",
    raw_scope_json: str | None = None,
    policy_path: str | Path | None = "logs/keyring_policy.json",
    eval_epoch_seconds: int | None = None,
    warn_within_hours: int = 72,
) -> SecurityPostureReport:
    """Computes an installation-wide cryptographic and operational compliance posture report."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    audit_path = Path(audit_log_path)
    sqlite_path = Path(db_path)
    pol_path = Path(policy_path) if policy_path is not None else None

    anchor = read_audit_chain_anchor(audit_path)
    with GuardClient(
        audit_log_path=audit_path,
        trusted_public_keys=trusted_public_keys,
    ) as guard:
        chain_status = guard.verify_audit_chain()

    policy = _load_revocation_policy(pol_path)
    revoked_map = policy.get("revoked_keys", {})
    revoked_ids = sorted(revoked_map.keys())
    active_ids = sorted(trusted_public_keys.keys())

    recommendations: list[str] = []
    score = 100

    if not chain_status.valid:
        score -= 50
        recommendations.append(
            f"CRITICAL: C++ Guard audit log hash chain verification failed ({chain_status.error_detail})."
        )

    if not active_ids:
        score -= 30
        recommendations.append("No active ECDSA P-256 public keys loaded in trusted keyring.")

    overlap = set(active_ids) & set(revoked_ids)
    if overlap:
        score -= 30
        recommendations.append(
            f"Revoked key_id(s) still present in active trusted_keys: {sorted(overlap)}."
        )

    scope_gov_dict: dict[str, Any] | None = None
    if raw_scope_json:
        gov = inspect_signed_scope(
            raw_scope_json=raw_scope_json,
            trusted_public_keys=trusted_public_keys,
            audit_log_path=audit_path,
            eval_epoch_seconds=eval_epoch_seconds,
            warn_within_hours=warn_within_hours,
        )
        scope_gov_dict = gov.to_dict()
        if not gov.valid:
            score -= 35
            recommendations.append(f"Active scope failed C++ Guard validation: {gov.guard_reason}")
        elif gov.expiring_soon:
            score -= 10
        for w in gov.warnings:
            recommendations.append(f"Scope advisory: {w}")

    campaign_metrics = _summarize_campaign_db(sqlite_path)
    att_store = AttestationStore(sqlite_path)
    all_releases = att_store.list_attestations(limit=500)
    release_metrics = {
        "total_attestations": len(all_releases),
        "active_releases": sum(1 for r in all_releases if r["status"] == "ACTIVE"),
        "rolled_back_releases": sum(1 for r in all_releases if r["status"] == "ROLLED_BACK"),
    }

    score = max(0, min(100, score))
    if not chain_status.valid or not active_ids or overlap or (scope_gov_dict and not scope_gov_dict["valid"]):
        posture_status = "NON_COMPLIANT"
    elif recommendations:
        posture_status = "ATTENTION_REQUIRED"
    else:
        posture_status = "COMPLIANT"

    return SecurityPostureReport(
        posture_status=posture_status,
        posture_score=score,
        evaluated_at_utc=now_utc,
        audit_chain_valid=bool(chain_status.valid),
        audit_chain_detail=str(chain_status.error_detail),
        audit_entry_count=int(anchor.get("entry_count", 0)),
        active_key_ids=active_ids,
        revoked_key_ids=revoked_ids,
        scope_governance=scope_gov_dict,
        campaign_metrics=campaign_metrics,
        release_metrics=release_metrics,
        findings_and_recommendations=recommendations,
    )


def render_posture_markdown(report: SecurityPostureReport) -> str:
    """Renders a SecurityPostureReport as a concise executive Markdown audit document."""
    lines = [
        "# CRS-Forge Security & Compliance Posture Report",
        "",
        f"- **Evaluated At (UTC):** `{report.evaluated_at_utc}`",
        f"- **Overall Posture:** **{report.posture_status}** (Score: `{report.posture_score}/100`)",
        f"- **C++ Guard Audit Chain:** `{'VALID' if report.audit_chain_valid else 'INVALID'}` ({report.audit_entry_count} entries)",
        f"- **Active Trusted Keys:** `{', '.join(report.active_key_ids) or 'none'}`",
        f"- **Revoked Keys:** `{', '.join(report.revoked_key_ids) or 'none'}`",
        "",
        "## Operational & Release Metrics",
        "",
        "| Metric | Value |",
        "| :--- | ---: |",
        f"| Total Campaigns | {report.campaign_metrics['total_campaigns']} |",
        f"| Completed Campaigns | {report.campaign_metrics['completed_campaigns']} |",
        f"| Staged Patches | {report.campaign_metrics['total_staged_patches']} |",
        f"| Verified Patches | {report.campaign_metrics['total_verified_patches']} |",
        f"| Active Release Attestations | {report.release_metrics['active_releases']} |",
        f"| Rolled-Back Attestations | {report.release_metrics['rolled_back_releases']} |",
        "",
    ]
    if report.findings_and_recommendations:
        lines.append("## Governance Advisories")
        lines.append("")
        for item in report.findings_and_recommendations:
            lines.append(f"- {item}")
        lines.append("")
    return "\n".join(lines)