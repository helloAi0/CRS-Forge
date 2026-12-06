"""Automated pytest suite verifying Phase 6 SARIF v2.1.0 export, Markdown reporting, SQLite WAL store, and API/CLI history."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main
from crs_forge.reporting import SARIF_SCHEMA_URI, export_campaign_to_sarif
from crs_forge.storage import CampaignStore


def _build_phase6_fixture(tmp_path: Path) -> tuple[Path, Path, Path, str, str, int]:
    workspace = tmp_path / "phase6_app"
    src_dir = workspace / "src"
    src_dir.mkdir(parents=True, exist_ok=True)

    py_target = src_dir / "worker.py"
    py_target.write_text(
        "import subprocess\n"
        "def execute_job(arg: str) -> None:\n"
        "    subprocess.run(arg, shell=True)\n",
        encoding="utf-8",
    )

    req_file = workspace / "requirements.txt"
    req_file.write_text("PyYAML==5.3.1\n", encoding="utf-8")

    private_key = ec.generate_private_key(ec.SECP256R1())
    spki_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_b64 = base64.b64encode(spki_der).decode("ascii")
    token_hash = hashlib.sha256(b"tier2-phase6-token").hexdigest()

    unsigned_scope = {
        "schema_version": "1.0.0",
        "scope_id": "scope-phase6-20261206",
        "owner_identity": "taha.udaipurwala@crs-forge.local",
        "authorized_project": "crs-forge-phase6-app",
        "trust_zone": "ZONE_0_DEFENSIVE_DEV",
        "allowed_targets": [workspace.as_posix()],
        "excluded_targets": [],
        "allowed_operations": [
            "CODE_REVIEW",
            "STATIC_ANALYSIS",
            "DEPENDENCY_AUDIT",
            "SAFE_VALIDATION_TEST",
            "PATCH_GENERATION",
            "REGRESSION_TEST",
        ],
        "valid_from_utc": "2026-11-01T00:00:00Z",
        "valid_until_utc": "2026-12-31T23:59:59Z",
        "human_approval": {
            "approved_by": "taha.udaipurwala@crs-forge.local",
            "approval_reference": "CHG-2026-7001",
            "approved_at_utc": "2026-11-01T00:00:00Z",
            "max_approved_tier": 2,
            "approval_token_sha256": token_hash,
        },
        "constraints": {
            "max_requests_per_minute": 60,
            "allow_network_egress": False,
            "require_isolated_container": False,
        },
    }

    canonical_bytes = json.dumps(unsigned_scope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    der_sig = private_key.sign(canonical_bytes, ec.ECDSA(hashes.SHA256()))
    signed_scope = dict(unsigned_scope)
    signed_scope["signature"] = {
        "algorithm": "ECDSA_P256_SHA256",
        "key_id": "phase6-key-2026",
        "signature_base64": base64.b64encode(der_sig).decode("ascii"),
    }

    eval_epoch = int(datetime(2026, 12, 6, 16, 0, 0, tzinfo=timezone.utc).timestamp())
    return workspace, py_target, req_file, json.dumps(signed_scope), pub_b64, eval_epoch


def test_sarif_v210_exporter_produces_valid_structure() -> None:
    """Verifies SARIF v2.1.0 schema, rules deduplication, severity levels, and fingerprints."""
    sarif = export_campaign_to_sarif(
        correlation_id="corr-sarif-01",
        project_id="demo-proj",
        trust_zone="ZONE_0_DEFENSIVE_DEV",
        status="COMPLETED",
        safety_audit_passed=True,
        audit_chain_valid=True,
        findings=[
            {
                "finding_id": "F-001",
                "cwe_id": "CWE-78",
                "severity": "HIGH",
                "file_path": "src/worker.py",
                "line_start": 3,
                "line_end": 3,
                "summary": "Command injection via shell=True",
                "confidence": 0.95,
            },
            {
                "finding_id": "F-002",
                "cwe_id": "CWE-78",
                "severity": "HIGH",
                "file_path": "src/other.py",
                "line_start": 10,
                "line_end": 10,
                "summary": "Second command injection sink",
                "confidence": 0.92,
            },
        ],
    )
    assert sarif["$schema"] == SARIF_SCHEMA_URI
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "CRS-Forge"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert len(run["results"]) == 2
    assert run["results"][0]["level"] == "error"
    assert len(run["results"][0]["fingerprints"]["primaryLocationLineHash"]) == 64


def test_sqlite_wal_campaign_store_roundtrip_and_reports(tmp_path: Path) -> None:
    """Verifies CampaignStore SQLite WAL persistence, SHA-256 report digest, and Markdown output."""
    db_file = tmp_path / "ledger" / "campaigns.sqlite3"
    store = CampaignStore(db_file)

    saved = store.save_campaign(
        correlation_id="corr-store-01",
        operator_id="taha.udaipurwala@crs-forge.local",
        project_id="crs-forge-store-test",
        trust_zone="ZONE_0_DEFENSIVE_DEV",
        status="COMPLETED",
        safety_audit_passed=True,
        audit_chain_valid=True,
        ast_findings_count=1,
        dependency_findings_count=0,
        orchestrator_findings_count=1,
        validated_findings_count=1,
        staged_patches_count=1,
        verified_patches_count=1,
        guard_rejections_count=0,
        findings=[
            {
                "finding_id": "F-101",
                "cwe_id": "CWE-78",
                "severity": "HIGH",
                "file_path": "src/worker.py",
                "line_start": 3,
                "line_end": 3,
                "summary": "shell=True detected",
            }
        ],
        staged_patches=[
            {
                "proposal_id": "PATCH-101",
                "target_file": "src/worker.py",
                "rationale": "Set shell=False",
                "unified_diff": "--- a/src/worker.py\n+++ b/src/worker.py\n@@ -3,1 +3,1 @@\n-subprocess.run(arg, shell=True)\n+subprocess.run(arg, shell=False)",
            }
        ],
    )
    assert len(saved.report_sha256) == 64

    loaded = store.get_campaign("corr-store-01")
    assert loaded is not None
    assert loaded.report_sha256 == saved.report_sha256
    assert len(store.list_campaigns()) == 1

    md_report = loaded.to_markdown()
    assert "# CRS-Forge Defensive Security Assessment — `corr-store-01`" in md_report
    assert "PATCH-101" in md_report


def test_fastapi_campaign_persistence_and_sarif_history_endpoints(tmp_path: Path) -> None:
    """Verifies POST /campaigns/run persists to SQLite and GET /campaigns + /sarif serve reports."""
    _, py_target, req_file, signed_scope, pub_b64, eval_epoch = _build_phase6_fixture(tmp_path)
    audit_log = tmp_path / "p6_audit.jsonl"
    ops_log = tmp_path / "p6_ops.jsonl"
    db_path = tmp_path / "p6_campaigns.sqlite3"

    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys={"phase6-key-2026": pub_b64},
        campaign_db_path=db_path,
    )

    with TestClient(app) as client:
        run_res = client.post(
            "/api/v1/campaigns/run",
            json={
                "correlation_id": "api-p6-camp-01",
                "operator_id": "taha.udaipurwala@crs-forge.local",
                "trust_zone": "ZONE_0_DEFENSIVE_DEV",
                "project_id": "crs-forge-phase6-app",
                "target_files": [py_target.as_posix()],
                "dependency_files": [req_file.as_posix()],
                "raw_scope_json": signed_scope,
                "current_epoch_seconds": eval_epoch,
                "approval_token": "tier2-phase6-token",
            },
        )
        assert run_res.status_code == 200

        list_res = client.get("/api/v1/campaigns")
        assert list_res.status_code == 200
        items = list_res.json()
        assert len(items) == 1
        assert items[0]["correlation_id"] == "api-p6-camp-01"

        detail_res = client.get("/api/v1/campaigns/api-p6-camp-01")
        assert detail_res.status_code == 200
        assert detail_res.json()["ast_findings_count"] == 1
        assert detail_res.json()["dependency_findings_count"] == 1

        sarif_res = client.get("/api/v1/campaigns/api-p6-camp-01/sarif")
        assert sarif_res.status_code == 200
        sarif_body = sarif_res.json()
        assert sarif_body["version"] == "2.1.0"
        assert len(sarif_body["runs"][0]["results"]) == 2


def test_cli_export_report_and_list_campaigns(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verifies CLI run-campaign with --db-path + --sarif-out + --md-out, list-campaigns, and export-report."""
    workspace = tmp_path / "cli_p6_repo"
    src_dir = workspace / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    target_py = src_dir / "task.py"
    target_py.write_text(
        "import subprocess\n"
        "def run_task(cmd: str) -> None:\n"
        "    subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )

    priv_pem = tmp_path / "p6.pem"
    trusted_json = tmp_path / "p6_trusted.json"
    scope_json = tmp_path / "p6_scope.json"
    db_path = tmp_path / "p6_cli.sqlite3"
    sarif_out = tmp_path / "reports" / "out.sarif.json"
    md_out = tmp_path / "reports" / "out.md"
    exported_sarif = tmp_path / "reports" / "reexported.sarif.json"

    assert (
        cli_main(
            [
                "keygen",
                "--key-id",
                "p6-cli-key",
                "--private-key",
                str(priv_pem),
                "--trusted-keys",
                str(trusted_json),
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert (
        cli_main(
            [
                "sign-scope",
                "--scope-id",
                "scope-p6-cli-20261206",
                "--owner",
                "taha.udaipurwala@crs-forge.local",
                "--project-id",
                "crs-forge-p6-cli",
                "--target",
                str(workspace),
                "--operation",
                "CODE_REVIEW",
                "--operation",
                "STATIC_ANALYSIS",
                "--operation",
                "SAFE_VALIDATION_TEST",
                "--operation",
                "PATCH_GENERATION",
                "--operation",
                "REGRESSION_TEST",
                "--max-tier",
                "2",
                "--approval-token",
                "p6-cli-token",
                "--key-id",
                "p6-cli-key",
                "--private-key",
                str(priv_pem),
                "--out",
                str(scope_json),
            ]
        )
        == 0
    )
    capsys.readouterr()

    rc_run = cli_main(
        [
            "run-campaign",
            "--scope-file",
            str(scope_json),
            "--trusted-keys",
            str(trusted_json),
            "--operator-id",
            "taha.udaipurwala@crs-forge.local",
            "--target",
            str(target_py),
            "--approval-token",
            "p6-cli-token",
            "--correlation-id",
            "cli-p6-corr-01",
            "--audit-log",
            str(tmp_path / "audit.jsonl"),
            "--ops-log",
            str(tmp_path / "ops.jsonl"),
            "--db-path",
            str(db_path),
            "--sarif-out",
            str(sarif_out),
            "--md-out",
            str(md_out),
        ]
    )
    assert rc_run == 0, capsys.readouterr().out
    capsys.readouterr()
    assert sarif_out.is_file()
    assert md_out.is_file()

    rc_list = cli_main(["list-campaigns", "--db-path", str(db_path)])
    assert rc_list == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed) == 1
    assert listed[0]["correlation_id"] == "cli-p6-corr-01"

    rc_exp = cli_main(
        [
            "export-report",
            "--correlation-id",
            "cli-p6-corr-01",
            "--db-path",
            str(db_path),
            "--sarif-out",
            str(exported_sarif),
        ]
    )
    assert rc_exp == 0
    capsys.readouterr()
    assert json.loads(exported_sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"
