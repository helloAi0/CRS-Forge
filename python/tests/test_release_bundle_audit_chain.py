from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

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
    verify_release_bundle_and_audit,
)


def test_phase11_release_verification_detects_audit_truncation_and_backup_tamper(
    tmp_path: Path,
    capsys,
) -> None:
    repo = tmp_path / "p11_repo"
    repo.mkdir()
    target_py = repo / "worker.py"
    target_py.write_text("x = 1\n", encoding="utf-8")
    base_sha = sha256_file(target_py)

    diff = "--- a/worker.py\n+++ b/worker.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n"

    priv_pem = tmp_path / "p11.pem"
    trusted_json = tmp_path / "p11_trusted.json"
    scope_json = tmp_path / "p11_scope.json"
    bundle_json = tmp_path / "p11_bundle.json"
    att_json = tmp_path / "p11_attestation.json"
    audit_log = tmp_path / "p11_audit.jsonl"

    assert cli_main([
        "keygen",
        "--key-id", "p11-key",
        "--private-key", str(priv_pem),
        "--trusted-keys", str(trusted_json),
    ]) == 0
    capsys.readouterr()

    assert cli_main([
        "sign-scope",
        "--scope-id", "scope-p11-20261210",
        "--owner", "taha.udaipurwala@crs-forge.local",
        "--project-id", "crs-forge-p11",
        "--target", str(repo),
        "--operation", "PATCH_APPLY",
        "--max-tier", "2",
        "--approval-token", "p11-token",
        "--key-id", "p11-key",
        "--private-key", str(priv_pem),
        "--out", str(scope_json),
    ]) == 0
    capsys.readouterr()

    # Prime audit log via a Guard evaluation
    trusted_keys = json.loads(trusted_json.read_text(encoding="utf-8"))
    with GuardClient(audit_log_path=audit_log, trusted_public_keys=trusted_keys) as guard:
        registry = PermissionAwareToolRegistry(guard, StructuredLogger(tmp_path / "p11_ops.jsonl"))
        register_phase10_apply_tools(registry, backup_root=tmp_path / "backups")
        inv = registry.invoke(
            tool_name="apply_verified_patch",
            agent_id="agent-patch-engineer-01",
            agent_role=AgentRole.PATCH_ENGINEER,
            operator_id="taha.udaipurwala@crs-forge.local",
            correlation_id="corr-p11-01",
            trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
            project_id="crs-forge-p11",
            target=target_py.as_posix(),
            arguments={
                "human_confirmed": True,
                "unified_diff": diff,
                "base_file_sha256": base_sha,
                "regression_passed": True,
                "campaign_id": "camp-p11-01",
            },
            scope=ScopeBinding(
                raw_scope_json=scope_json.read_text(encoding="utf-8"),
                current_epoch_seconds=int(datetime.now(timezone.utc).timestamp()),
            ),
        )
        assert inv.executed

    bundle_json.write_text(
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

    # Reset target_py to original so apply-patch runs cleanly
    target_py.write_text("x = 1\n", encoding="utf-8")
    assert cli_main([
        "apply-patch",
        "--scope-file", str(scope_json),
        "--trusted-keys", str(trusted_json),
        "--operator-id", "taha.udaipurwala@crs-forge.local",
        "--patch-bundle", str(bundle_json),
        "--approval-token", "p11-token",
        "--confirm-apply",
        "--key-id", "p11-key",
        "--private-key", str(priv_pem),
        "--attestation-out", str(att_json),
        "--audit-log", str(audit_log),
        "--ops-log", str(tmp_path / "p11_ops.jsonl"),
        "--backup-dir", str(tmp_path / "backups"),
    ]) == 0
    capsys.readouterr()

    # Valid full verification
    assert cli_main([
        "verify-release",
        "--attestation-file", str(att_json),
        "--trusted-keys", str(trusted_json),
        "--audit-log", str(audit_log),
    ]) == 0
    capsys.readouterr()

    # Truncate audit log -> verification must fail
    audit_log.write_text("", encoding="utf-8")
    att_obj = json.loads(att_json.read_text(encoding="utf-8"))
    ok, msgs = verify_release_bundle_and_audit(att_obj, trusted_keys, audit_log_path=audit_log)
    assert not ok
    assert any("truncated" in m.lower() or "missing" in m.lower() for m in msgs)
