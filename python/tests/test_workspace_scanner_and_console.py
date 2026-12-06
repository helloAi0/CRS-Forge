"""Automated pytest suite verifying Phase 8 recursive workspace discovery, Operator Console UI, and CLI repo scans."""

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
from crs_forge.pipeline import discover_workspace_targets


def test_discover_workspace_targets_ignores_venv_and_respects_exclusions(tmp_path: Path) -> None:
    """Verifies recursive workspace discovery skips .git/.venv and honors scope excluded_targets."""
    repo = tmp_path / "sample_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "secrets").mkdir(parents=True)
    (repo / ".venv" / "lib").mkdir(parents=True)
    (repo / ".git").mkdir(parents=True)

    app_py = repo / "src" / "app.py"
    app_py.write_text("import os\n", encoding="utf-8")
    req_txt = repo / "requirements.txt"
    req_txt.write_text("requests==2.31.0\n", encoding="utf-8")

    (repo / "secrets" / "keys.py").write_text("SECRET = '123'\n", encoding="utf-8")
    (repo / ".venv" / "lib" / "site.py").write_text("# ignored\n", encoding="utf-8")
    (repo / ".git" / "config.py").write_text("# ignored\n", encoding="utf-8")

    result = discover_workspace_targets(
        repo,
        excluded_targets=[(repo / "secrets").as_posix()],
    )
    assert result.source_files == [app_py.as_posix()]
    assert result.dependency_files == [req_txt.as_posix()]
    assert result.skipped_excluded_count >= 1


def test_operator_console_html_and_fastapi_workspace_dir_campaign(tmp_path: Path) -> None:
    """Verifies GET / & GET /console HTML UI and POST /api/v1/campaigns/run with workspace_dir."""
    repo = tmp_path / "p8_web_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "secrets").mkdir(parents=True)

    vuln_py = repo / "src" / "executor.py"
    vuln_py.write_text(
        "import subprocess\n"
        "def run_cmd(cmd: str) -> None:\n"
        "    subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("PyYAML==5.3.1\n", encoding="utf-8")
    (repo / "secrets" / "credentials.py").write_text("TOKEN = 'secret'\n", encoding="utf-8")

    private_key = ec.generate_private_key(ec.SECP256R1())
    pub_b64 = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).decode("ascii")
    token = "phase8-tier2-token"
    unsigned_scope = {
        "schema_version": "1.0.0",
        "scope_id": "scope-phase8-web-20261206",
        "owner_identity": "taha.udaipurwala@crs-forge.local",
        "authorized_project": "crs-forge-phase8-web",
        "trust_zone": "ZONE_0_DEFENSIVE_DEV",
        "allowed_targets": [repo.as_posix()],
        "excluded_targets": [(repo / "secrets").as_posix()],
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
            "approval_reference": "CHG-2026-9001",
            "approved_at_utc": "2026-11-01T00:00:00Z",
            "max_approved_tier": 2,
            "approval_token_sha256": hashlib.sha256(token.encode("utf-8")).hexdigest(),
        },
        "constraints": {
            "max_requests_per_minute": 60,
            "allow_network_egress": False,
            "require_isolated_container": False,
        },
    }
    sig = private_key.sign(
        json.dumps(unsigned_scope, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        ec.ECDSA(hashes.SHA256()),
    )
    signed_scope = dict(unsigned_scope)
    signed_scope["signature"] = {
        "algorithm": "ECDSA_P256_SHA256",
        "key_id": "phase8-key-2026",
        "signature_base64": base64.b64encode(sig).decode("ascii"),
    }
    eval_epoch = int(datetime(2026, 12, 6, 18, 0, 0, tzinfo=timezone.utc).timestamp())

    app = create_app(
        audit_log_path=tmp_path / "p8_audit.jsonl",
        operational_log_path=tmp_path / "p8_ops.jsonl",
        trusted_public_keys={"phase8-key-2026": pub_b64},
        campaign_db_path=tmp_path / "p8_campaigns.sqlite3",
    )

    with TestClient(app) as client:
        ui_root = client.get("/")
        assert ui_root.status_code == 200
        assert "CRS-Forge — Operator Security Console" in ui_root.text
        assert "/api/v1/campaigns/run" in ui_root.text

        ui_console = client.get("/console")
        assert ui_console.status_code == 200

        camp_res = client.post(
            "/api/v1/campaigns/run",
            json={
                "correlation_id": "api-p8-workspace-01",
                "operator_id": "taha.udaipurwala@crs-forge.local",
                "trust_zone": "ZONE_0_DEFENSIVE_DEV",
                "project_id": "crs-forge-phase8-web",
                "workspace_dir": repo.as_posix(),
                "raw_scope_json": json.dumps(signed_scope),
                "current_epoch_seconds": eval_epoch,
                "approval_token": token,
            },
        )
        assert camp_res.status_code == 200
        body = camp_res.json()
        assert body["status"] == "COMPLETED"
        assert body["ast_findings_count"] == 1
        assert body["dependency_findings_count"] == 1
        assert body["verified_patches_count"] == 1


def test_cli_run_campaign_with_workspace_dir(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verifies crs-forge run-campaign --workspace-dir discovers files and exports SARIF."""
    repo = tmp_path / "cli_p8_repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "worker.py").write_text(
        "import subprocess\n"
        "def launch(cmd: str) -> None:\n"
        "    subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text("PyYAML==5.3.1\n", encoding="utf-8")

    priv_pem = tmp_path / "p8.pem"
    trusted_json = tmp_path / "p8_trusted.json"
    scope_json = tmp_path / "p8_scope.json"
    sarif_out = tmp_path / "reports" / "repo.sarif.json"

    assert cli_main(["keygen", "--key-id", "p8-cli-key", "--private-key", str(priv_pem), "--trusted-keys", str(trusted_json)]) == 0
    capsys.readouterr()

    assert (
        cli_main(
            [
                "sign-scope",
                "--scope-id",
                "scope-p8-cli-20261206",
                "--owner",
                "taha.udaipurwala@crs-forge.local",
                "--project-id",
                "crs-forge-p8-cli",
                "--target",
                str(repo),
                "--operation",
                "CODE_REVIEW",
                "--operation",
                "STATIC_ANALYSIS",
                "--operation",
                "DEPENDENCY_AUDIT",
                "--operation",
                "SAFE_VALIDATION_TEST",
                "--operation",
                "PATCH_GENERATION",
                "--operation",
                "REGRESSION_TEST",
                "--max-tier",
                "2",
                "--approval-token",
                "p8-cli-token",
                "--key-id",
                "p8-cli-key",
                "--private-key",
                str(priv_pem),
                "--out",
                str(scope_json),
            ]
        )
        == 0
    )
    capsys.readouterr()

    rc = cli_main(
        [
            "run-campaign",
            "--scope-file",
            str(scope_json),
            "--trusted-keys",
            str(trusted_json),
            "--operator-id",
            "taha.udaipurwala@crs-forge.local",
            "--workspace-dir",
            str(repo),
            "--approval-token",
            "p8-cli-token",
            "--correlation-id",
            "cli-p8-repo-01",
            "--audit-log",
            str(tmp_path / "p8_cli_audit.jsonl"),
            "--ops-log",
            str(tmp_path / "p8_cli_ops.jsonl"),
            "--db-path",
            str(tmp_path / "p8_cli.sqlite3"),
            "--sarif-out",
            str(sarif_out),
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "COMPLETED"
    assert out["ast_findings_count"] == 1
    assert out["dependency_findings_count"] == 1
    assert sarif_out.is_file()
