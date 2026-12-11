from __future__ import annotations

import json
from pathlib import Path

from crs_forge.cli.main import main as cli_main
from crs_forge.pipeline.patch_applier import sha256_file, verify_release_bundle_and_audit


def test_phase11_release_bundle_audit_anchor_and_guard_rollback(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "p11_repo"
    repo.mkdir()
    target_py = repo / "service.py"
    original_code = (
        "import subprocess\n"
        "def run_cmd(cmd: str) -> None:\n"
        "    subprocess.run(cmd, shell=True)\n"
    )
    target_py.write_text(original_code, encoding="utf-8")
    base_sha = sha256_file(target_py)

    diff = (
        "--- a/service.py\n"
        "+++ b/service.py\n"
        "@@ -3,1 +3,1 @@\n"
        "-    subprocess.run(cmd, shell=True)\n"
        "+    subprocess.run(cmd, shell=False)\n"
    )

    priv_pem = tmp_path / "p11.pem"
    trusted_json = tmp_path / "p11_trusted.json"
    scope_json = tmp_path / "p11_scope.json"
    patch_bundle_json = tmp_path / "patch_bundle.json"
    att_json = tmp_path / "release_attestation.json"
    rel_bundle_json = tmp_path / "release_bundle.json"
    rel_bundle_zip = tmp_path / "release_bundle.zip"
    rbk_att_json = tmp_path / "rollback_attestation.json"
    audit_log = tmp_path / "p11_audit.jsonl"
    ops_log = tmp_path / "p11_ops.jsonl"
    backup_dir = tmp_path / "backups"

    assert cli_main([
        "keygen",
        "--key-id", "p11-key-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "sign-scope",
        "--scope-id", "scope-p11-20261211",
        "--owner", "taha.udaipurwala@crs-forge.local",
        "--project-id", "crs-forge-p11",
        "--target", str(repo),
        "--operation", "PATCH_APPLY",
        "--max-tier", "2",
        "--approval-token", "p11-tier2-token",
        "--key-id", "p11-key-01",
        "--private-key", str(priv_pem),
        "--out", str(scope_json),
    ]) == 0
    capsys.readouterr()

    patch_bundle_json.write_text(
        json.dumps({
            "campaign_id": "camp-p11-01",
            "patches": [{
                "target_file": target_py.as_posix(),
                "unified_diff": diff,
                "base_file_sha256": base_sha,
                "regression_passed": True,
            }],
        }),
        encoding="utf-8",
    )

    # 1. Apply patch and emit Phase 10 release attestation
    assert cli_main([
        "apply-patch",
        "--scope-file", str(scope_json),
        "--trusted-keys", str(trusted_json),
        "--operator-id", "taha.udaipurwala@crs-forge.local",
        "--patch-bundle", str(patch_bundle_json),
        "--approval-token", "p11-tier2-token",
        "--approval-reference", "CHG-2026-1101",
        "--confirm-apply",
        "--key-id", "p11-key-01",
        "--private-key", str(priv_pem),
        "--attestation-out", str(att_json),
        "--audit-log", str(audit_log),
        "--ops-log", str(ops_log),
        "--backup-dir", str(backup_dir),
    ]) == 0
    capsys.readouterr()
    assert "shell=False" in target_py.read_text(encoding="utf-8")

    # 2. Export self-contained release bundle (JSON + ZIP) and verify end-to-end
    assert cli_main([
        "export-release-bundle",
        "--attestation-file", str(att_json),
        "--patch-bundle", str(patch_bundle_json),
        "--audit-log", str(audit_log),
        "--out", str(rel_bundle_json),
        "--zip-out", str(rel_bundle_zip),
    ]) == 0
    capsys.readouterr()
    assert rel_bundle_zip.is_file()

    assert cli_main([
        "verify-release",
        "--attestation-file", str(rel_bundle_json),
        "--trusted-keys", str(trusted_json),
        "--audit-log", str(audit_log),
    ]) == 0
    capsys.readouterr()

    # 3. Audit-log truncation must fail verify_release_bundle_and_audit
    saved_audit = audit_log.read_text(encoding="utf-8")
    audit_log.write_text("", encoding="utf-8")
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    att_obj = json.loads(att_json.read_text(encoding="utf-8"))
    ok, msgs = verify_release_bundle_and_audit(att_obj, trusted_keys, audit_log_path=audit_log)
    assert not ok
    assert any("truncated" in m.lower() or "missing" in m.lower() for m in msgs)
    audit_log.write_text(saved_audit, encoding="utf-8")

    # 4. Guard-mediated rollback restores original file and emits signed rollback attestation
    assert cli_main([
        "rollback-patch",
        "--scope-file", str(scope_json),
        "--trusted-keys", str(trusted_json),
        "--operator-id", "taha.udaipurwala@crs-forge.local",
        "--attestation-file", str(att_json),
        "--approval-token", "p11-tier2-token",
        "--approval-reference", "CHG-2026-1102-RBK",
        "--confirm-rollback",
        "--key-id", "p11-key-01",
        "--private-key", str(priv_pem),
        "--rollback-attestation-out", str(rbk_att_json),
        "--audit-log", str(audit_log),
        "--ops-log", str(ops_log),
    ]) == 0
    capsys.readouterr()

    assert target_py.read_text(encoding="utf-8") == original_code
    assert sha256_file(target_py) == base_sha
    rbk_obj = json.loads(rbk_att_json.read_text(encoding="utf-8"))
    assert rbk_obj["attestation_type"] == "CRS_FORGE_ROLLBACK_ATTESTATION"
    assert rbk_obj["signature"]["algorithm"] == "ECDSA_P256_SHA256"