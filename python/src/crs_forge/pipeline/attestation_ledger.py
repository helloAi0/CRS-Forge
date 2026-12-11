from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SEVERITY_RANK: dict[str, int] = {
    "NONE": 99,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclass(frozen=True)
class CiGateVerdict:
    passed: bool
    exit_code: int
    correlation_id: str
    fail_on_severity: str
    require_verified_patches: bool
    blocking_reasons: list[str]
    metrics: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def evaluate_ci_gate(
    *,
    correlation_id: str,
    campaign_status: str,
    safety_audit_passed: bool,
    audit_chain_valid: bool,
    findings: list[dict[str, Any]],
    staged_patches_count: int,
    verified_patches_count: int,
    regression_passed: bool | None,
    fail_on_severity: str = "HIGH",
    require_verified_patches: bool = True,
) -> CiGateVerdict:
    """Evaluates campaign findings, Guard audit integrity, and patch verification for CI pipelines."""
    threshold_key = fail_on_severity.strip().upper()
    if threshold_key not in _SEVERITY_RANK:
        raise ValueError(
            f"Unsupported fail_on_severity {fail_on_severity!r}; expected one of {sorted(_SEVERITY_RANK)}."
        )
    threshold_rank = _SEVERITY_RANK[threshold_key]

    reasons: list[str] = []
    if campaign_status != "COMPLETED":
        reasons.append(f"Campaign status is {campaign_status!r} (expected 'COMPLETED').")
    if not safety_audit_passed:
        reasons.append("SafetyAuditorAgent verdict failed.")
    if not audit_chain_valid:
        reasons.append("C++ Guard SHA-256 audit log chain verification failed.")

    blocking_findings: list[dict[str, Any]] = []
    for f in findings:
        sev = str(f.get("severity", "MEDIUM")).upper()
        if _SEVERITY_RANK.get(sev, 2) >= threshold_rank:
            blocking_findings.append(f)

    if blocking_findings and threshold_key != "NONE":
        if not require_verified_patches or verified_patches_count < len(blocking_findings):
            reasons.append(
                f"Detected {len(blocking_findings)} finding(s) at or above {threshold_key} "
                f"with {verified_patches_count} verified patch(es)."
            )

    if require_verified_patches and staged_patches_count > 0 and verified_patches_count < staged_patches_count:
        reasons.append(
            f"Only {verified_patches_count}/{staged_patches_count} staged patches passed verification."
        )

    if regression_passed is False:
        reasons.append("Sandboxed regression test suite failed.")

    passed = len(reasons) == 0
    return CiGateVerdict(
        passed=passed,
        exit_code=0 if passed else 1,
        correlation_id=correlation_id,
        fail_on_severity=threshold_key,
        require_verified_patches=require_verified_patches,
        blocking_reasons=reasons,
        metrics={
            "campaign_status": campaign_status,
            "total_findings": len(findings),
            "blocking_findings": len(blocking_findings),
            "staged_patches_count": staged_patches_count,
            "verified_patches_count": verified_patches_count,
            "regression_passed": regression_passed,
            "audit_chain_valid": audit_chain_valid,
            "safety_audit_passed": safety_audit_passed,
        },
    )


class AttestationStore:
    """SQLite WAL-backed lifecycle ledger for signed release and rollback attestations."""

    def __init__(self, db_path: str | Path = "logs/campaigns.sqlite3") -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS release_attestations (
                    attestation_id TEXT PRIMARY KEY,
                    campaign_id TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    trust_zone TEXT NOT NULL,
                    operator_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    issued_at_utc TEXT NOT NULL,
                    rolled_back_at_utc TEXT,
                    rollback_id TEXT,
                    target_count INTEGER NOT NULL,
                    attestation_json TEXT NOT NULL,
                    rollback_json TEXT
                )
                """
            )

    def record_release_attestation(self, attestation: dict[str, Any]) -> None:
        manifest = attestation.get("patch_manifest", [])
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO release_attestations (
                    attestation_id,
                    campaign_id,
                    correlation_id,
                    scope_id,
                    project_id,
                    trust_zone,
                    operator_id,
                    status,
                    issued_at_utc,
                    rolled_back_at_utc,
                    rollback_id,
                    target_count,
                    attestation_json,
                    rollback_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, NULL, NULL, ?, ?, NULL)
                """,
                (
                    str(attestation["attestation_id"]),
                    str(attestation.get("campaign_id", "")),
                    str(attestation.get("correlation_id", "")),
                    str(attestation.get("scope_id", "")),
                    str(attestation.get("project_id", "")),
                    str(attestation.get("trust_zone", "ZONE_0_DEFENSIVE_DEV")),
                    str(attestation.get("operator_id", "")),
                    str(attestation.get("issued_at_utc", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))),
                    len(manifest),
                    json.dumps(attestation),
                ),
            )

    def mark_attestation_rolled_back(
        self,
        *,
        attestation_id: str,
        rollback_attestation: dict[str, Any],
    ) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE release_attestations
                SET status = 'ROLLED_BACK',
                    rolled_back_at_utc = ?,
                    rollback_id = ?,
                    rollback_json = ?
                WHERE attestation_id = ?
                """,
                (
                    str(
                        rollback_attestation.get(
                            "issued_at_utc",
                            datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        )
                    ),
                    str(rollback_attestation.get("rollback_id", "")),
                    json.dumps(rollback_attestation),
                    attestation_id,
                ),
            )
            return cur.rowcount > 0

    def get_attestation(self, attestation_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM release_attestations WHERE attestation_id = ?",
                (attestation_id,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_dict(row)

    def list_attestations(
        self,
        *,
        project_id: str | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if project_id:
            clauses.append("project_id = ?")
            params.append(project_id)
        if status:
            clauses.append("status = ?")
            params.append(status.upper())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, int(limit)))

        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM release_attestations
                {where_sql}
                ORDER BY issued_at_utc DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "attestation_id": row["attestation_id"],
            "campaign_id": row["campaign_id"],
            "correlation_id": row["correlation_id"],
            "scope_id": row["scope_id"],
            "project_id": row["project_id"],
            "trust_zone": row["trust_zone"],
            "operator_id": row["operator_id"],
            "status": row["status"],
            "issued_at_utc": row["issued_at_utc"],
            "rolled_back_at_utc": row["rolled_back_at_utc"],
            "rollback_id": row["rollback_id"],
            "target_count": row["target_count"],
            "attestation": json.loads(row["attestation_json"]),
            "rollback_attestation": json.loads(row["rollback_json"]) if row["rollback_json"] else None,
        }