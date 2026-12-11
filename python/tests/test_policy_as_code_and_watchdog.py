from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main


def test_phase16_policy_as_code_integrity_watchdog_and_dashboard(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "p16_repo"
    repo.mkdir()
    service_py = repo / "service.py"
    service_py.write_text("def ping() -> str:\n    return 'pong'\n", encoding="utf-8")

    priv_pem = tmp_path / "p16.pem"
    trusted_json = tmp_path / "p16_trusted.json"
    policy_json = tmp_path / "p16_keyring_policy.json"
    scope_json = tmp_path / "p16_scope.json"
    pac_pass_json = tmp_path / "p16_policy_pass.json"
    pac_fail_json = tmp_path / "p16_policy_fail.json"
    baseline_json = tmp_path / "p16_integrity_baseline.json"
    dashboard_html = tmp_path / "p16_dashboard.html"
    audit_log = tmp_path / "p16_audit.jsonl"
    ops_log = tmp_path / "p16_ops.jsonl"
    db_path = tmp_path / "p16.sqlite3"

    assert cli_main([
        "keygen",
        "--key-id", "p16-key-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "sign-scope",
        "--scope-id", "scope-p16-20261212",
        "--owner", "taha.udaipurwala@crs-forge.local",
        "--project-id", "crs-forge-p16",
        "--target", str(repo),
        "--exclude", str(repo / "secrets"),
        "--operation", "CODE_REVIEW",
        "--max-tier", "1",
        "--key-id", "p16-key-01",
        "--private-key", str(priv_pem),
        "--out", str(scope_json),
    ]) == 0
    capsys.readouterr()

    # 1. Policy-as-Code passes when posture, exclusions, and tier bounds match
    pac_pass_json.write_text(
        json.dumps({
            "policy_name": "enterprise-prod-guardrails",
            "rules": {
                "min_posture_score": 90,
                "require_audit_chain_valid": True,
                "require_scope_valid": True,
                "min_scope_remaining_hours": 24,
                "max_allowed_tier": 1,
                "required_excluded_substrings": ["secrets"],
                "forbid_network_egress": True,
            },
        }),
        encoding="utf-8",
    )
    assert cli_main([
        "policy-check",
        "--policy-file", str(pac_pass_json),
        "--trusted-keys", str(trusted_json),
        "--scope-file", str(scope_json),
        "--audit-log", str(audit_log),
        "--db-path", str(db_path),
        "--keyring-policy", str(policy_json),
    ]) == 0
    pac_out = json.loads(capsys.readouterr().out)
    assert pac_out["passed"] is True

    # 2. Policy-as-Code fails closed when max_allowed_tier=0 is violated
    pac_fail_json.write_text(
        json.dumps({
            "policy_name": "strict-tier0-only",
            "rules": {"max_allowed_tier": 0},
        }),
        encoding="utf-8",
    )
    assert cli_main([
        "policy-check",
        "--policy-file", str(pac_fail_json),
        "--trusted-keys", str(trusted_json),
        "--scope-file", str(scope_json),
        "--audit-log", str(audit_log),
        "--db-path", str(db_path),
        "--keyring-policy", str(policy_json),
    ]) == 1
    pac_fail_out = json.loads(capsys.readouterr().out)
    assert pac_fail_out["passed"] is False
    assert any("max_approved_tier" in v for v in pac_fail_out["violations"])

    # 3. Capture integrity baseline and verify clean state
    assert cli_main([
        "snapshot-integrity",
        "--baseline-id", "base-p16-01",
        "--trusted-keys", str(trusted_json),
        "--audit-log", str(audit_log),
        "--db-path", str(db_path),
        "--keyring-policy", str(policy_json),
        "--scope-file", str(scope_json),
        "--watch-file", str(service_py),
        "--out", str(baseline_json),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "verify-integrity",
        "--baseline-file", str(baseline_json),
    ]) == 0
    capsys.readouterr()

    # 4. Export executive HTML dashboard
    assert cli_main([
        "export-dashboard",
        "--trusted-keys", str(trusted_json),
        "--scope-file", str(scope_json),
        "--audit-log", str(audit_log),
        "--db-path", str(db_path),
        "--keyring-policy", str(policy_json),
        "--out", str(dashboard_html),
    ]) == 0
    capsys.readouterr()
    html_text = dashboard_html.read_text(encoding="utf-8")
    assert "CRS-Forge Executive Security &amp; Governance Dashboard" in html_text
    assert "COMPLIANT" in html_text

    # 5. FastAPI policy-check, verify-integrity (detecting drift), and HTML dashboard endpoints
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        dash_res = client.get("/api/v1/governance/dashboard")
        assert dash_res.status_code == 200
        assert "CRS-Forge Executive Security" in dash_res.text

        # Introduce unauthorized file drift on service.py
        service_py.write_text("def ping() -> str:\n    return 'tampered'\n", encoding="utf-8")
        drift_res = client.post(
            "/api/v1/governance/verify-integrity",
            json={"baseline_doc": json.loads(baseline_json.read_text(encoding="utf-8"))},
        )
        assert drift_res.status_code == 200
        drift_body = drift_res.json()
        assert drift_body["valid"] is False
        assert drift_body["exit_code"] == 1
        assert any("HASH_DRIFT" in v for v in drift_body["violations"])