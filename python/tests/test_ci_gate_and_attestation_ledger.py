from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main
from crs_forge.pipeline.patch_applier import sha256_file


def test_phase12_ci_gate_and_attestation_lifecycle_ledger(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "p12_repo"
    repo.mkdir()
    target_py = repo / "runner.py"
    target_py.write_text(
        "import subprocess\n"
        "def execute(cmd: str) -> None:\n"
        "    subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    base_sha = sha256_file(target_py)

    priv_pem = tmp_path / "p12.pem"
    trusted_json = tmp_path / "p12_trusted.json"
    scope_ro_json = tmp_path / "p12_scope_ro.json"
    scope_apply_json = tmp_path / "p12_scope_apply.json"
    db_path = tmp_path / "p12.sqlite3"
    audit_log = tmp_path / "p12_audit.jsonl"
    ops_log = tmp_path / "p12_ops.jsonl"
    att_json = tmp_path / "p12_attestation.json"
    patch_bundle_json = tmp_path / "p12_patch_bundle.json"

    assert cli_main([
        "keygen",
        "--key-id", "p12-key-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    # Read-only scope (no PATCH_GENERATION) -> findings stay unpatched -> ci-gate blocks with exit code 1
    assert cli_main([
        "sign-scope",
        "--scope-id", "scope-p12-ro-20261211",
        "--owner", "taha.udaipurwala@crs-forge.local",
        "--project-id", "crs-forge-p12",
        "--target", str(repo),
        "--operation", "CODE_REVIEW",
        "--operation", "STATIC_ANALYSIS",
        "--max-tier", "1",
        "--approval-token", "p12-ro-token",
        "--key-id", "p12-key-01",
        "--private-key", str(priv_pem),
        "--out", str(scope_ro_json),
    ]) == 0
    capsys.readouterr()

    rc_fail = cli_main([
        "ci-gate",
        "--scope-file", str(scope_ro_json),
        "--trusted-keys", str(trusted_json),
        "--operator-id", "taha.udaipurwala@crs-forge.local",
        "--approval-token", "p12-ro-token",
        "--target", str(target_py),
        "--fail-on-severity", "HIGH",
        "--db-path", str(db_path),
        "--audit-log", str(audit_log),
        "--ops-log", str(ops_log),
    ])
    assert rc_fail == 1
    gate_out = json.loads(capsys.readouterr().out)
    assert gate_out["passed"] is False

    # Full scope with PATCH_APPLY -> apply-patch records ACTIVE -> rollback-patch marks ROLLED_BACK
    assert cli_main([
        "sign-scope",
        "--scope-id", "scope-p12-apply-20261211",
        "--owner", "taha.udaipurwala@crs-forge.local",
        "--project-id", "crs-forge-p12",
        "--target", str(repo),
        "--operation", "PATCH_APPLY",
        "--max-tier", "2",
        "--approval-token", "p12-tier2-token",
        "--key-id", "p12-key-01",
        "--private-key", str(priv_pem),
        "--out", str(scope_apply_json),
    ]) == 0
    capsys.readouterr()

    diff = (
        "--- a/runner.py\n"
        "+++ b/runner.py\n"
        "@@ -3,1 +3,1 @@\n"
        "-    subprocess.run(cmd, shell=True)\n"
        "+    subprocess.run(cmd, shell=False)\n"
    )
    patch_bundle_json.write_text(
        json.dumps({
            "campaign_id": "camp-p12-01",
            "patches": [{
                "target_file": target_py.as_posix(),
                "unified_diff": diff,
                "base_file_sha256": base_sha,
                "regression_passed": True,
            }],
        }),
        encoding="utf-8",
    )

    assert cli_main([
        "apply-patch",
        "--scope-file", str(scope_apply_json),
        "--trusted-keys", str(trusted_json),
        "--operator-id", "taha.udaipurwala@crs-forge.local",
        "--patch-bundle", str(patch_bundle_json),
        "--approval-token", "p12-tier2-token",
        "--confirm-apply",
        "--key-id", "p12-key-01",
        "--private-key", str(priv_pem),
        "--attestation-out", str(att_json),
        "--db-path", str(db_path),
        "--audit-log", str(audit_log),
        "--ops-log", str(ops_log),
        "--backup-dir", str(tmp_path / "backups"),
    ]) == 0
    capsys.readouterr()

    assert cli_main(["list-releases", "--db-path", str(db_path), "--status", "ACTIVE"]) == 0
    active_list = json.loads(capsys.readouterr().out)
    assert active_list["count"] == 1
    att_id = active_list["releases"][0]["attestation_id"]

    assert cli_main([
        "rollback-patch",
        "--scope-file", str(scope_apply_json),
        "--trusted-keys", str(trusted_json),
        "--operator-id", "taha.udaipurwala@crs-forge.local",
        "--attestation-file", str(att_json),
        "--approval-token", "p12-tier2-token",
        "--confirm-rollback",
        "--key-id", "p12-key-01",
        "--private-key", str(priv_pem),
        "--db-path", str(db_path),
        "--audit-log", str(audit_log),
        "--ops-log", str(ops_log),
    ]) == 0
    capsys.readouterr()

    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        res = client.get(f"/api/v1/releases/{att_id}")
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "ROLLED_BACK"
        assert body["rollback_id"] is not None