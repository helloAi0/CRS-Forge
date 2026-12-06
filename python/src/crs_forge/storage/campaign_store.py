"""SQLite WAL campaign ledger for persisting CRS-Forge runs and generating reports."""

from __future__ import annotations

import contextlib
import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from crs_forge.reporting.markdown_reporter import render_campaign_markdown
from crs_forge.reporting.sarif_exporter import export_campaign_to_sarif


@dataclass(frozen=True)
class CampaignRecord:
    """Persisted campaign execution record stored in SQLite WAL."""

    correlation_id: str
    created_at_utc: str
    operator_id: str
    project_id: str
    trust_zone: str
    status: str
    safety_audit_passed: bool
    audit_chain_valid: bool
    ast_findings_count: int
    dependency_findings_count: int
    orchestrator_findings_count: int
    validated_findings_count: int
    staged_patches_count: int
    verified_patches_count: int
    guard_rejections_count: int
    findings: list[dict[str, Any]]
    staged_patches: list[dict[str, Any]]
    report_sha256: str

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "correlation_id": self.correlation_id,
            "created_at_utc": self.created_at_utc,
            "operator_id": self.operator_id,
            "project_id": self.project_id,
            "trust_zone": self.trust_zone,
            "status": self.status,
            "safety_audit_passed": self.safety_audit_passed,
            "audit_chain_valid": self.audit_chain_valid,
            "ast_findings_count": self.ast_findings_count,
            "dependency_findings_count": self.dependency_findings_count,
            "orchestrator_findings_count": self.orchestrator_findings_count,
            "validated_findings_count": self.validated_findings_count,
            "staged_patches_count": self.staged_patches_count,
            "verified_patches_count": self.verified_patches_count,
            "guard_rejections_count": self.guard_rejections_count,
            "report_sha256": self.report_sha256,
        }

    def to_sarif(self) -> dict[str, Any]:
        return export_campaign_to_sarif(
            correlation_id=self.correlation_id,
            project_id=self.project_id,
            trust_zone=self.trust_zone,
            status=self.status,
            safety_audit_passed=self.safety_audit_passed,
            audit_chain_valid=self.audit_chain_valid,
            findings=self.findings,
        )

    def to_markdown(self) -> str:
        return render_campaign_markdown(
            correlation_id=self.correlation_id,
            created_at_utc=self.created_at_utc,
            operator_id=self.operator_id,
            project_id=self.project_id,
            trust_zone=self.trust_zone,
            status=self.status,
            safety_audit_passed=self.safety_audit_passed,
            audit_chain_valid=self.audit_chain_valid,
            report_sha256=self.report_sha256,
            findings=self.findings,
            staged_patches=self.staged_patches,
            guard_rejections_count=self.guard_rejections_count,
        )


class CampaignStore:
    """Thread-safe SQLite WAL persistence store for defensive security campaigns."""

    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_schema()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _initialize_schema(self) -> None:
        with contextlib.closing(self._connect()) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS campaigns (
                    correlation_id TEXT PRIMARY KEY,
                    created_at_utc TEXT NOT NULL,
                    operator_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    trust_zone TEXT NOT NULL,
                    status TEXT NOT NULL,
                    safety_audit_passed INTEGER NOT NULL,
                    audit_chain_valid INTEGER NOT NULL,
                    ast_findings_count INTEGER NOT NULL,
                    dependency_findings_count INTEGER NOT NULL,
                    orchestrator_findings_count INTEGER NOT NULL,
                    validated_findings_count INTEGER NOT NULL,
                    staged_patches_count INTEGER NOT NULL,
                    verified_patches_count INTEGER NOT NULL,
                    guard_rejections_count INTEGER NOT NULL,
                    findings_json TEXT NOT NULL,
                    staged_patches_json TEXT NOT NULL,
                    report_sha256 TEXT NOT NULL
                );
                """
            )
            conn.commit()

    def save_campaign(
        self,
        *,
        correlation_id: str,
        operator_id: str,
        project_id: str,
        trust_zone: str,
        status: str,
        safety_audit_passed: bool,
        audit_chain_valid: bool,
        ast_findings_count: int,
        dependency_findings_count: int,
        orchestrator_findings_count: int,
        validated_findings_count: int,
        staged_patches_count: int,
        verified_patches_count: int,
        guard_rejections_count: int,
        findings: Sequence[Mapping[str, Any]],
        staged_patches: Sequence[Mapping[str, Any]],
        created_at_utc: Optional[str] = None,
    ) -> CampaignRecord:
        timestamp = created_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        findings_list = [dict(f) for f in findings]
        patches_list = [dict(p) for p in staged_patches]

        canonical_payload = json.dumps(
            {
                "correlation_id": correlation_id,
                "project_id": project_id,
                "trust_zone": trust_zone,
                "status": status,
                "safety_audit_passed": safety_audit_passed,
                "audit_chain_valid": audit_chain_valid,
                "findings": findings_list,
                "staged_patches": patches_list,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        report_sha256 = hashlib.sha256(canonical_payload).hexdigest()

        record = CampaignRecord(
            correlation_id=correlation_id,
            created_at_utc=timestamp,
            operator_id=operator_id,
            project_id=project_id,
            trust_zone=trust_zone,
            status=status,
            safety_audit_passed=safety_audit_passed,
            audit_chain_valid=audit_chain_valid,
            ast_findings_count=ast_findings_count,
            dependency_findings_count=dependency_findings_count,
            orchestrator_findings_count=orchestrator_findings_count,
            validated_findings_count=validated_findings_count,
            staged_patches_count=staged_patches_count,
            verified_patches_count=verified_patches_count,
            guard_rejections_count=guard_rejections_count,
            findings=findings_list,
            staged_patches=patches_list,
            report_sha256=report_sha256,
        )

        with contextlib.closing(self._connect()) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO campaigns (
                    correlation_id, created_at_utc, operator_id, project_id, trust_zone,
                    status, safety_audit_passed, audit_chain_valid,
                    ast_findings_count, dependency_findings_count, orchestrator_findings_count,
                    validated_findings_count, staged_patches_count, verified_patches_count,
                    guard_rejections_count, findings_json, staged_patches_json, report_sha256
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    record.correlation_id,
                    record.created_at_utc,
                    record.operator_id,
                    record.project_id,
                    record.trust_zone,
                    record.status,
                    int(record.safety_audit_passed),
                    int(record.audit_chain_valid),
                    record.ast_findings_count,
                    record.dependency_findings_count,
                    record.orchestrator_findings_count,
                    record.validated_findings_count,
                    record.staged_patches_count,
                    record.verified_patches_count,
                    record.guard_rejections_count,
                    json.dumps(record.findings),
                    json.dumps(record.staged_patches),
                    record.report_sha256,
                ),
            )
            conn.commit()

        return record

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> CampaignRecord:
        return CampaignRecord(
            correlation_id=str(row["correlation_id"]),
            created_at_utc=str(row["created_at_utc"]),
            operator_id=str(row["operator_id"]),
            project_id=str(row["project_id"]),
            trust_zone=str(row["trust_zone"]),
            status=str(row["status"]),
            safety_audit_passed=bool(row["safety_audit_passed"]),
            audit_chain_valid=bool(row["audit_chain_valid"]),
            ast_findings_count=int(row["ast_findings_count"]),
            dependency_findings_count=int(row["dependency_findings_count"]),
            orchestrator_findings_count=int(row["orchestrator_findings_count"]),
            validated_findings_count=int(row["validated_findings_count"]),
            staged_patches_count=int(row["staged_patches_count"]),
            verified_patches_count=int(row["verified_patches_count"]),
            guard_rejections_count=int(row["guard_rejections_count"]),
            findings=json.loads(str(row["findings_json"])),
            staged_patches=json.loads(str(row["staged_patches_json"])),
            report_sha256=str(row["report_sha256"]),
        )

    def get_campaign(self, correlation_id: str) -> Optional[CampaignRecord]:
        with contextlib.closing(self._connect()) as conn:
            cur = conn.execute(
                "SELECT * FROM campaigns WHERE correlation_id = ?;",
                (correlation_id,),
            )
            row = cur.fetchone()
            return self._row_to_record(row) if row is not None else None

    def list_campaigns(self, limit: int = 50) -> list[CampaignRecord]:
        with contextlib.closing(self._connect()) as conn:
            cur = conn.execute(
                "SELECT * FROM campaigns ORDER BY created_at_utc DESC, rowid DESC LIMIT ?;",
                (max(1, limit),),
            )
            return [self._row_to_record(r) for r in cur.fetchall()]
