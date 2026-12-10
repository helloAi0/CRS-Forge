from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crs_forge.bridge.guard_client import GuardClient
from crs_forge.tools.registry import ScopeBinding
from crs_forge.telemetry.structured_logger import StructuredLogger
from crs_forge.models.agent_messages import AgentRole
from crs_forge.models.guard_contracts import TrustZone
from crs_forge.tools.registry import PermissionAwareToolRegistry
from crs_forge.cli.main import main as cli_main
from crs_forge.pipeline.patch_applier import (
    register_phase10_apply_tools,
    sha256_file,
    verify_release_attestation,
)


def test_phase10_guard_policy_toctou_and_cli_apply_with_attestation(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "p10_repo"
    repo.mkdir()
    target_py = repo / "app.py"
    target_py.write_text(
        "import subprocess\n"
        "def run_job(cmd: str) -> None:\n"
        "    subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    base_sha = sha256_file(target_py)

    diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -3,1 +3,1 @@\n"
        "-    subprocess.run(cmd, shell=True)\n"
        "+    subprocess.run(cmd, shell=False)\n"
    )

    priv_pem = tmp_path / "p10.pem"
    trusted_json = tmp_path / "p10_trusted.json"
    read_only_scope = tmp_path / "scope_ro.json"
    apply_scope = tmp_path / "scope_apply.json"
    bundle_json = tmp_path / "patch_bundle.json"
    attestation_json = tmp_path / "release_attestation.json"

    assert cli_main([
        "keygen",
        "--key-id", "p10-key-01",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    # 1. Scope WITHOUT PATCH_APPLY must be denied by C++ Guard
    assert cli_main([
        "sign-scope",
        "--scope-id", "scope-p10-ro-20261210",
        "--owner", "taha.udaipurwala@crs-forge.local",
        "--project-id", "crs-forge-p10",
        "--target", str(repo),
        "--operation", "PATCH_GENERATION",
        "--operation", "REGRESSION_TEST",
        "--max-tier", "2",
        "--approval-token", "p10-token",
        "--key-id", "p10-key-01",
        "--private-key", str(priv_pem),
        "--out", str(read_only_scope),
    ]) == 0
    capsys.readouterr()

    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    with GuardClient(
        audit_log_path=tmp_path / "guard.jsonl",
        trusted_public_keys=trusted_keys,
    ) as guard:
        registry = PermissionAwareToolRegistry(guard, StructuredLogger(tmp_path / "ops.jsonl"))
        register_phase10_apply_tools(registry, backup_root=tmp_path / "backups")

        denied = registry.invoke(
            tool_name="apply_verified_patch",
            agent_id="agent-patch-engineer-01",
            agent_role=AgentRole.PATCH_ENGINEER,
            operator_id="taha.udaipurwala@crs-forge.local",
            correlation_id="corr-p10-deny",
            trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
            project_id="crs-forge-p10",
            target=target_py.as_posix(),
            arguments={
                "human_confirmed": True,
                "unified_diff": diff,
                "base_file_sha256": base_sha,
                "regression_passed": True,
            },
            scope=ScopeBinding(
                raw_scope_json=read_only_scope.read_text(encoding="utf-8"),
                current_epoch_seconds=int(datetime.now(timezone.utc).timestamp()),
            ),
        )
        assert not denied.executed
        assert "shell=True" in target_py.read_text(encoding="utf-8")

    # 2. Scope WITH PATCH_APPLY + CLI apply-patch + Cryptographic Release Attestation
    assert cli_main([
        "sign-scope",
        "--scope-id", "scope-p10-apply-20261210",
        "--owner", "taha.udaipurwala@crs-forge.local",
        "--project-id", "crs-forge-p10",
        "--target", str(repo),
        "--operation", "PATCH_GENERATION",
        "--operation", "REGRESSION_TEST",
        "--operation", "PATCH_APPLY",
        "--max-tier", "2",
        "--approval-token", "p10-token",
        "--key-id", "p10-key-01",
        "--private-key", str(priv_pem),
        "--out", str(apply_scope),
    ]) == 0
    capsys.readouterr()

    bundle_json.write_text(
        json.dumps({
            "campaign_id": "camp-p10-001",
            "patches": [{
                "target_file": target_py.as_posix(),
                "unified_diff": diff,
                "base_file_sha256": base_sha,
                "regression_passed": True,
            }],
        }),
        encoding="utf-8",
    )

    rc = cli_main([
        "apply-patch",
        "--scope-file", str(apply_scope),
        "--trusted-keys", str(trusted_json),
        "--operator-id", "taha.udaipurwala@crs-forge.local",
        "--patch-bundle", str(bundle_json),
        "--approval-token", "p10-token",
        "--approval-reference", "CHG-2026-1001",
        "--confirm-apply",
        "--key-id", "p10-key-01",
        "--private-key", str(priv_pem),
        "--attestation-out", str(attestation_json),
        "--audit-log", str(tmp_path / "guard.jsonl"),
        "--ops-log", str(tmp_path / "ops.jsonl"),
        "--backup-dir", str(tmp_path / "backups"),
    ])
    assert rc == 0
    capsys.readouterr()

    assert "shell=False" in target_py.read_text(encoding="utf-8")
    assert attestation_json.is_file()

    # 3. Verify valid attestation via CLI and library
    assert cli_main([
        "verify-attestation",
        "--attestation-file", str(attestation_json),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    # 4. Tamper with target file on disk -> attestation verification must fail closed
    target_py.write_text("# tampered\n", encoding="utf-8")
    att_obj = json.loads(attestation_json.read_text(encoding="utf-8"))
    ok, reason = verify_release_attestation(att_obj, trusted_keys, verify_disk_hashes=True)
    assert not ok
    assert "Disk hash mismatch" in reason
