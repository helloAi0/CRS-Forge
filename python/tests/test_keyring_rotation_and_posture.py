from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main
from crs_forge.pipeline.patch_applier import sha256_file


def test_phase14_keyring_rotation_revocation_and_compliance_posture(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "p14_repo"
    repo.mkdir()
    target_py = repo / "task_exec.py"
    target_py.write_text(
        "import subprocess\n"
        "def run_task(cmd: str) -> None:\n"
        "    subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    base_sha = sha256_file(target_py)

    priv_v1 = tmp_path / "p14_v1.pem"
    priv_v2 = tmp_path / "p14_v2.pem"
    trusted_json = tmp_path / "p14_trusted.json"
    policy_json = tmp_path / "p14_keyring_policy.json"
    scope_v1_json = tmp_path / "p14_scope_v1.json"
    scope_v2_json = tmp_path / "p14_scope_v2.json"
    patch_bundle_json = tmp_path / "p14_patch_bundle.json"
    att_v1_json = tmp_path / "p14_att_v1.json"
    posture_md = tmp_path / "p14_posture.md"
    audit_log = tmp_path / "p14_audit.jsonl"
    ops_log = tmp_path / "p14_ops.jsonl"
    db_path = tmp_path / "p14.sqlite3"

    # 1. Generate v1 key, sign scope, and apply a verified patch
    assert cli_main([
        "keygen",
        "--key-id", "p14-key-v1",
        "--private-key", str(priv_v1),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "sign-scope",
        "--scope-id", "scope-p14-v1-20261211",
        "--owner", "taha.udaipurwala@crs-forge.local",
        "--project-id", "crs-forge-p14",
        "--target", str(repo),
        "--operation", "PATCH_APPLY",
        "--max-tier", "2",
        "--approval-token", "p14-tier2-token",
        "--key-id", "p14-key-v1",
        "--private-key", str(priv_v1),
        "--out", str(scope_v1_json),
    ]) == 0
    capsys.readouterr()

    diff = (
        "--- a/task_exec.py\n"
        "+++ b/task_exec.py\n"
        "@@ -3,1 +3,1 @@\n"
        "-    subprocess.run(cmd, shell=True)\n"
        "+    subprocess.run(cmd, shell=False)\n"
    )
    patch_bundle_json.write_text(
        json.dumps({
            "campaign_id": "camp-p14-01",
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
        "--scope-file", str(scope_v1_json),
        "--trusted-keys", str(trusted_json),
        "--operator-id", "taha.udaipurwala@crs-forge.local",
        "--patch-bundle", str(patch_bundle_json),
        "--approval-token", "p14-tier2-token",
        "--confirm-apply",
        "--key-id", "p14-key-v1",
        "--private-key", str(priv_v1),
        "--attestation-out", str(att_v1_json),
        "--db-path", str(db_path),
        "--audit-log", str(audit_log),
        "--ops-log", str(ops_log),
        "--backup-dir", str(tmp_path / "backups"),
    ]) == 0
    capsys.readouterr()

    # 2. Rotate key to p14-key-v2 and retire p14-key-v1
    assert cli_main([
        "rotate-key",
        "--new-key-id", "p14-key-v2",
        "--private-key", str(priv_v2),
        "--trusted-keys", str(trusted_json),
        "--retire-key-id", "p14-key-v1",
        "--keyring-policy", str(policy_json),
    ]) == 0
    rot_out = json.loads(capsys.readouterr().out)
    assert rot_out["active_key_ids"] == ["p14-key-v2"]
    assert rot_out["revoked_key_ids"] == ["p14-key-v1"]

    # 3. C++ Guard rejects scope signed by retired p14-key-v1, and verify-release rejects v1 attestation
    assert cli_main([
        "inspect-scope",
        "--scope-file", str(scope_v1_json),
        "--trusted-keys", str(trusted_json),
        "--approval-token", "p14-tier2-token",
        "--audit-log", str(audit_log),
    ]) == 1
    capsys.readouterr()

    assert cli_main([
        "verify-release",
        "--attestation-file", str(att_v1_json),
        "--trusted-keys", str(trusted_json),
        "--audit-log", str(audit_log),
    ]) == 1
    capsys.readouterr()

    # 4. Sign scope with p14-key-v2 (with excluded_targets) and run strict audit-posture
    assert cli_main([
        "sign-scope",
        "--scope-id", "scope-p14-v2-20261211",
        "--owner", "taha.udaipurwala@crs-forge.local",
        "--project-id", "crs-forge-p14",
        "--target", str(repo),
        "--exclude", str(repo / "secrets"),
        "--operation", "CODE_REVIEW",
        "--max-tier", "1",
        "--key-id", "p14-key-v2",
        "--private-key", str(priv_v2),
        "--out", str(scope_v2_json),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "audit-posture",
        "--trusted-keys", str(trusted_json),
        "--scope-file", str(scope_v2_json),
        "--audit-log", str(audit_log),
        "--db-path", str(db_path),
        "--keyring-policy", str(policy_json),
        "--md-out", str(posture_md),
        "--strict",
    ]) == 0
    posture_out = json.loads(capsys.readouterr().out)
    assert posture_out["posture_status"] == "COMPLIANT"
    assert posture_out["posture_score"] == 100
    assert posture_out["release_metrics"]["active_releases"] == 1
    assert "COMPLIANT" in posture_md.read_text(encoding="utf-8")

    # 5. FastAPI governance keyring and posture endpoints
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        kr = client.get("/api/v1/governance/keyring")
        assert kr.status_code == 200
        assert kr.json()["active_key_ids"] == ["p14-key-v2"]

        pos = client.get("/api/v1/governance/posture")
        assert pos.status_code == 200
        assert pos.json()["audit_chain_valid"] is True