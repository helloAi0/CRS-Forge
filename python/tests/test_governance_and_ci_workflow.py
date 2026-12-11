from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main


def test_phase13_scope_governance_ci_emitter_and_rest_gate(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "p13_repo"
    repo.mkdir()
    target_py = repo / "app_worker.py"
    target_py.write_text(
        "import subprocess\n"
        "def run_job(arg: str) -> None:\n"
        "    subprocess.run(arg, shell=True)\n",
        encoding="utf-8",
    )

    priv_pem = tmp_path / "p13.pem"
    trusted_json = tmp_path / "p13_trusted.json"
    scope_json = tmp_path / "p13_scope.json"
    workflow_yml = tmp_path / ".github" / "workflows" / "crs-forge-gate.yml"
    audit_log = tmp_path / "p13_audit.jsonl"
    ops_log = tmp_path / "p13_ops.jsonl"
    db_path = tmp_path / "p13.sqlite3"

    assert cli_main([
        "keygen",
        "--key-id", "p13-key-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "sign-scope",
        "--scope-id", "scope-p13-gov-20261211",
        "--owner", "taha.udaipurwala@crs-forge.local",
        "--project-id", "crs-forge-p13",
        "--target", str(repo),
        "--operation", "CODE_REVIEW",
        "--operation", "STATIC_ANALYSIS",
        "--max-tier", "1",
        "--approval-token", "p13-ro-token",
        "--key-id", "p13-key-01",
        "--private-key", str(priv_pem),
        "--out", str(scope_json),
    ]) == 0
    capsys.readouterr()

    # 1. inspect-scope succeeds and flags expiring_soon when warn-within-hours exceeds 30-day TTL
    assert cli_main([
        "inspect-scope",
        "--scope-file", str(scope_json),
        "--trusted-keys", str(trusted_json),
        "--warn-within-hours", "1000",
        "--audit-log", str(audit_log),
    ]) == 0
    gov_report = json.loads(capsys.readouterr().out)
    assert gov_report["valid"] is True
    assert gov_report["expiring_soon"] is True
    assert gov_report["key_id"] == "p13-key-01"

    # 2. inspect-scope fails closed when evaluated past valid_until
    future_epoch = int(datetime.now(timezone.utc).timestamp()) + (45 * 86400)
    rc_exp = cli_main([
        "inspect-scope",
        "--scope-file", str(scope_json),
        "--trusted-keys", str(trusted_json),
        "--epoch-seconds", str(future_epoch),
        "--audit-log", str(audit_log),
    ])
    assert rc_exp == 1
    exp_report = json.loads(capsys.readouterr().out)
    assert exp_report["valid"] is False

    # 3. init-ci emits hardened GitHub Actions workflow using CI secrets only
    assert cli_main([
        "init-ci",
        "--project-id", "crs-forge-p13",
        "--fail-on-severity", "HIGH",
        "--workflow-out", str(workflow_yml),
    ]) == 0
    capsys.readouterr()
    yml_content = workflow_yml.read_text(encoding="utf-8")
    assert "crs-forge ci-gate" in yml_content
    assert "secrets.CRS_FORGE_SCOPE_JSON" in yml_content
    assert "secrets.CRS_FORGE_APPROVAL_TOKEN" in yml_content
    assert "p13-ro-token" not in yml_content

    # 4. POST /api/v1/ci/gate blocks unpatched HIGH finding under read-only scope
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    raw_scope = scope_json.read_text(encoding="utf-8")
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        res = client.post(
            "/api/v1/ci/gate",
            json={
                "correlation_id": "api-p13-gate-01",
                "operator_id": "taha.udaipurwala@crs-forge.local",
                "project_id": "crs-forge-p13",
                "target_files": [target_py.as_posix()],
                "raw_scope_json": raw_scope,
                "current_epoch_seconds": int(datetime.now(timezone.utc).timestamp()),
                "approval_token": "p13-ro-token",
                "fail_on_severity": "HIGH",
            },
        )
        assert res.status_code == 200
        verdict = res.json()
        assert verdict["passed"] is False
        assert verdict["exit_code"] == 1