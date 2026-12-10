"""Automated pytest suite verifying Phase 9 sandboxed regression execution & patch bundle export."""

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
from crs_forge.bridge.guard_client import GuardClient
from crs_forge.cli.main import main as cli_main
from crs_forge.models.agent_messages import AgentRole
from crs_forge.models.guard_contracts import TrustZone
from crs_forge.pipeline import (
    SandboxedRegressionRunner,
    register_phase9_regression_tools,
)
from crs_forge.telemetry.structured_logger import StructuredLogger
from crs_forge.tools import PermissionAwareToolRegistry, ScopeBinding


def test_sandboxed_regression_runner_applies_patch_runs_pytest_and_rolls_back(tmp_path: Path) -> None:
    """Verifies SandboxedRegressionRunner runs pytest against patched file and restores exact bytes."""
    repo = tmp_path / "reg_pass_repo"
    repo.mkdir()
    target_py = repo / "runner.py"
    original_code = (
        "import subprocess\n"
        "def run_cmd(cmd: str) -> None:\n"
        "    subprocess.run(cmd, shell=True)\n"
    )
    target_py.write_text(original_code, encoding="utf-8")
    original_bytes = target_py.read_bytes()

    test_py = repo / "test_runner.py"
    test_py.write_text(
        "from pathlib import Path\n"
        "def test_no_shell_true() -> None:\n"
        f"    src = Path({target_py.as_posix()!r}).read_text(encoding='utf-8')\n"
        "    assert 'shell=False' in src\n"
        "    assert 'shell=True' not in src\n",
        encoding="utf-8",
    )

    diff = (
        "--- a/runner.py\n"
        "+++ b/runner.py\n"
        "@@ -3,1 +3,1 @@\n"
        "-    subprocess.run(cmd, shell=True)\n"
        "+    subprocess.run(cmd, shell=False)\n"
    )

    runner = SandboxedRegressionRunner(timeout_seconds=20.0)
    res = runner.run_pytest_with_patch(
        target_file=target_py,
        unified_diff=diff,
        test_paths=[test_py],
        working_dir=repo,
    )

    assert res.passed is True
    assert res.exit_code == 0
    assert res.patched_sha256 != res.before_sha256
    assert res.rollback_verified is True
    assert res.restored_sha256 == res.before_sha256
    assert target_py.read_bytes() == original_bytes


def test_sandboxed_regression_runner_detects_failing_test_and_still_rolls_back(tmp_path: Path) -> None:
    """Verifies broken patches fail pytest cleanly while still restoring pre-patch file bytes."""
    repo = tmp_path / "reg_fail_repo"
    repo.mkdir()
    math_py = repo / "calc.py"
    math_py.write_text(
        "def add(a: int, b: int) -> int:\n"
        "    return a + b\n",
        encoding="utf-8",
    )
    original_bytes = math_py.read_bytes()

    test_py = repo / "test_calc.py"
    test_py.write_text(
        "from calc import add\n"
        "def test_add() -> None:\n"
        "    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )

    breaking_diff = (
        "--- a/calc.py\n"
        "+++ b/calc.py\n"
        "@@ -2,1 +2,1 @@\n"
        "-    return a + b\n"
        "+    return a - b\n"
    )

    runner = SandboxedRegressionRunner(timeout_seconds=20.0)
    res = runner.run_pytest_with_patch(
        target_file=math_py,
        unified_diff=breaking_diff,
        test_paths=[test_py],
        working_dir=repo,
    )

    assert res.passed is False
    assert res.exit_code != 0
    assert res.rollback_verified is True
    assert math_py.read_bytes() == original_bytes


def test_guard_regression_tool_api_campaign_and_patch_bundle_export(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verifies Guard REGRESSION_TEST policy enforcement, API patch bundle endpoint, and CLI --patch-out."""
    repo = tmp_path / "p9_repo"
    repo.mkdir()
    target_py = repo / "service.py"
    target_py.write_text(
        "import subprocess\n"
        "def exec_task(cmd: str) -> None:\n"
        "    subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    test_py = repo / "test_service.py"
    test_py.write_text(
        "from pathlib import Path\n"
        "def test_service_hardened() -> None:\n"
        f"    content = Path({target_py.as_posix()!r}).read_text(encoding='utf-8')\n"
        "    assert 'shell=False' in content\n",
        encoding="utf-8",
    )

    private_key = ec.generate_private_key(ec.SECP256R1())
    pub_b64 = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).decode("ascii")
    token = "p9-tier2-token"

    def _sign_scope(ops: list[str]) -> str:
        unsigned = {
            "schema_version": "1.0.0",
            "scope_id": "scope-phase9-20261206",
            "owner_identity": "taha.udaipurwala@crs-forge.local",
            "authorized_project": "crs-forge-phase9",
            "trust_zone": "ZONE_0_DEFENSIVE_DEV",
            "allowed_targets": [repo.as_posix()],
            "excluded_targets": [],
            "allowed_operations": ops,
            "valid_from_utc": "2026-11-01T00:00:00Z",
            "valid_until_utc": "2026-12-31T23:59:59Z",
            "human_approval": {
                "approved_by": "taha.udaipurwala@crs-forge.local",
                "approval_reference": "CHG-2026-9901",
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
            json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            ec.ECDSA(hashes.SHA256()),
        )
        signed = dict(unsigned)
        signed["signature"] = {
            "algorithm": "ECDSA_P256_SHA256",
            "key_id": "p9-key-2026",
            "signature_base64": base64.b64encode(sig).decode("ascii"),
        }
        return json.dumps(signed)

    eval_epoch = int(datetime(2026, 12, 6, 19, 0, 0, tzinfo=timezone.utc).timestamp())
    diff = (
        "--- a/service.py\n"
        "+++ b/service.py\n"
        "@@ -3,1 +3,1 @@\n"
        "-    subprocess.run(cmd, shell=True)\n"
        "+    subprocess.run(cmd, shell=False)\n"
    )

    with GuardClient(
        audit_log_path=tmp_path / "p9_guard.jsonl",
        trusted_public_keys={"p9-key-2026": pub_b64},
    ) as guard:
        logger = StructuredLogger(tmp_path / "p9_ops.jsonl")
        registry = PermissionAwareToolRegistry(guard, logger)
        register_phase9_regression_tools(registry)

        denied = registry.invoke(
            tool_name="run_sandboxed_regression",
            agent_id="agent-patch-verifier-01",
            agent_role=AgentRole.REGRESSION_VERIFIER,
            operator_id="taha.udaipurwala@crs-forge.local",
            correlation_id="corr-p9-deny-01",
            trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
            project_id="crs-forge-phase9",
            target=target_py.as_posix(),
            arguments={"unified_diff": diff, "test_paths": [test_py.as_posix()]},
            scope=ScopeBinding(
                raw_scope_json=_sign_scope(["CODE_REVIEW", "STATIC_ANALYSIS"]),
                current_epoch_seconds=eval_epoch,
            ),
        )
        assert denied.executed is False

    full_scope_json = _sign_scope(
        [
            "CODE_REVIEW",
            "STATIC_ANALYSIS",
            "SAFE_VALIDATION_TEST",
            "PATCH_GENERATION",
            "REGRESSION_TEST",
        ]
    )
    db_path = tmp_path / "p9_campaigns.sqlite3"
    app = create_app(
        audit_log_path=tmp_path / "p9_api_audit.jsonl",
        operational_log_path=tmp_path / "p9_api_ops.jsonl",
        trusted_public_keys={"p9-key-2026": pub_b64},
        campaign_db_path=db_path,
    )

    with TestClient(app) as client:
        run_res = client.post(
            "/api/v1/campaigns/run",
            json={
                "correlation_id": "api-p9-camp-01",
                "operator_id": "taha.udaipurwala@crs-forge.local",
                "trust_zone": "ZONE_0_DEFENSIVE_DEV",
                "project_id": "crs-forge-phase9",
                "target_files": [target_py.as_posix()],
                "regression_test_paths": [test_py.as_posix()],
                "raw_scope_json": full_scope_json,
                "current_epoch_seconds": eval_epoch,
                "approval_token": token,
            },
        )
        assert run_res.status_code == 200
        run_body = run_res.json()
        assert run_body["status"] == "COMPLETED"
        assert run_body["verified_patches_count"] == 1
        assert run_body["regression_passed"] is True

        patches_res = client.get("/api/v1/campaigns/api-p9-camp-01/patches")
        assert patches_res.status_code == 200
        patch_manifest = patches_res.json()
        assert patch_manifest["verified_patch_count"] == 1
        assert len(patch_manifest["bundle_sha256"]) == 64
        assert "subprocess.run(cmd, shell=False)" in patch_manifest["unified_patch_bundle"]

    patch_file = tmp_path / "exports" / "api-p9-camp-01.patch"
    rc = cli_main(
        [
            "export-report",
            "--correlation-id",
            "api-p9-camp-01",
            "--db-path",
            str(db_path),
            "--patch-out",
            str(patch_file),
        ]
    )
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert patch_file.is_file()
    assert cli_out["verified_patch_count"] == 1
    assert "subprocess.run(cmd, shell=False)" in patch_file.read_text(encoding="utf-8")
