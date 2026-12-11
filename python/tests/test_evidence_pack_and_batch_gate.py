from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from crs_forge.api.app import create_app
from crs_forge.cli.main import main as cli_main


def test_phase15_batch_gate_signed_evidence_pack_and_gitlab_ci(tmp_path: Path, capsys) -> None:
    svc_clean = tmp_path / "svc_clean"
    svc_clean.mkdir()
    clean_py = svc_clean / "math_util.py"
    clean_py.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")

    svc_vuln = tmp_path / "svc_vuln"
    svc_vuln.mkdir()
    vuln_py = svc_vuln / "exec_util.py"
    vuln_py.write_text(
        "import subprocess\ndef run(c: str) -> None:\n    subprocess.run(c, shell=True)\n",
        encoding="utf-8",
    )

    priv_pem = tmp_path / "p15.pem"
    trusted_json = tmp_path / "p15_trusted.json"
    policy_json = tmp_path / "p15_policy.json"
    scope_clean_json = tmp_path / "p15_scope_clean.json"
    scope_vuln_json = tmp_path / "p15_scope_vuln.json"
    manifest_json = tmp_path / "p15_batch_manifest.json"
    evidence_json = tmp_path / "p15_evidence_pack.json"
    gitlab_yml = tmp_path / ".gitlab-ci.yml"
    audit_log = tmp_path / "p15_audit.jsonl"
    ops_log = tmp_path / "p15_ops.jsonl"
    db_path = tmp_path / "p15.sqlite3"

    assert cli_main([
        "keygen",
        "--key-id", "p15-key-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    for scope_id, target_dir, out_file in [
        ("scope-p15-clean-20261212", svc_clean, scope_clean_json),
        ("scope-p15-vuln-20261212", svc_vuln, scope_vuln_json),
    ]:
        assert cli_main([
            "sign-scope",
            "--scope-id", scope_id,
            "--owner", "taha.udaipurwala@crs-forge.local",
            "--project-id", "crs-forge-p15",
            "--target", str(target_dir),
            "--exclude", str(target_dir / "secrets"),
            "--operation", "CODE_REVIEW",
            "--operation", "STATIC_ANALYSIS",
            "--max-tier", "1",
            "--approval-token", "p15-ro-token",
            "--key-id", "p15-key-01",
            "--private-key", str(priv_pem),
            "--out", str(out_file),
        ]) == 0
        capsys.readouterr()

    # 1. Batch gate with clean + vulnerable read-only target blocks overall with exit_code 1
    manifest_json.write_text(
        json.dumps({
            "targets": [
                {
                    "name": "svc-clean",
                    "scope_file": str(scope_clean_json),
                    "target_files": [clean_py.as_posix()],
                    "fail_on_severity": "HIGH",
                },
                {
                    "name": "svc-vuln",
                    "scope_file": str(scope_vuln_json),
                    "target_files": [vuln_py.as_posix()],
                    "fail_on_severity": "HIGH",
                },
            ]
        }),
        encoding="utf-8",
    )
    rc_batch = cli_main([
        "batch-gate",
        "--manifest", str(manifest_json),
        "--trusted-keys", str(trusted_json),
        "--operator-id", "taha.udaipurwala@crs-forge.local",
        "--approval-token", "p15-ro-token",
        "--db-path", str(db_path),
        "--audit-log", str(audit_log),
        "--ops-log", str(ops_log),
    ])
    assert rc_batch == 1
    batch_out = json.loads(capsys.readouterr().out)
    assert batch_out["passed_targets"] == 1
    assert batch_out["failed_targets"] == 1

    # 2. Export signed compliance evidence pack and verify signature
    assert cli_main([
        "export-evidence",
        "--bundle-id", "ev-p15-20261212",
        "--key-id", "p15-key-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
        "--scope-file", str(scope_clean_json),
        "--audit-log", str(audit_log),
        "--db-path", str(db_path),
        "--keyring-policy", str(policy_json),
        "--out", str(evidence_json),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "verify-evidence",
        "--evidence-file", str(evidence_json),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    ver_ok = json.loads(capsys.readouterr().out)
    assert ver_ok["valid"] is True

    # 3. Tamper detection on signed evidence pack fails closed
    tampered_path = tmp_path / "p15_evidence_tampered.json"
    tampered_doc = json.loads(evidence_json.read_text(encoding="utf-8"))
    tampered_doc["posture_report"]["posture_score"] = 999
    tampered_path.write_text(json.dumps(tampered_doc, indent=2), encoding="utf-8")

    assert cli_main([
        "verify-evidence",
        "--evidence-file", str(tampered_path),
        "--trusted-keys", str(trusted_json),
    ]) == 1
    capsys.readouterr()

    # 4. Generate .gitlab-ci.yml and validate FastAPI endpoints
    assert cli_main([
        "init-gitlab-ci",
        "--project-id", "crs-forge-p15",
        "--workflow-out", str(gitlab_yml),
    ]) == 0
    capsys.readouterr()
    gl_text = gitlab_yml.read_text(encoding="utf-8")
    assert "crs-forge ci-gate" in gl_text
    assert "$CRS_FORGE_SCOPE_JSON" in gl_text

    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys=trusted_keys,
        campaign_db_path=db_path,
    )
    with TestClient(app) as client:
        v_res = client.post(
            "/api/v1/governance/verify-evidence",
            json={"evidence_pack": json.loads(evidence_json.read_text(encoding="utf-8"))},
        )
        assert v_res.status_code == 200
        assert v_res.json()["valid"] is True

        g_res = client.post(
            "/api/v1/ci/gitlab-workflow",
            json={"project_id": "crs-forge-p15", "fail_on_severity": "HIGH"},
        )
        assert g_res.status_code == 200
        assert "crs-forge ci-gate" in g_res.json()["gitlab_ci_yaml"]