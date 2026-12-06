"""Automated pytest suite verifying Phase 4 AST scanners, dependency auditing, sandbox rollback, and FastAPI campaigns."""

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
from crs_forge.models.agent_messages import AgentRole
from crs_forge.models.guard_contracts import TrustZone
from crs_forge.pipeline import (
    DependencyAuditor,
    PatchApplicationError,
    PythonAstSecurityScanner,
    SafePatchSandbox,
    register_phase4_pipeline_tools,
)
from crs_forge.telemetry.structured_logger import StructuredLogger
from crs_forge.tools import PermissionAwareToolRegistry, ScopeBinding


def _build_phase4_fixture(
    tmp_path: Path,
    approval_token: str = "tier2-phase4-approved-2026",
) -> tuple[Path, Path, Path, str, str, int]:
    workspace = tmp_path / "phase4_app"
    src_dir = workspace / "src"
    src_dir.mkdir(parents=True, exist_ok=True)

    py_target = src_dir / "service.py"
    py_target.write_text(
        '"""Service module. Docstring mention of eval(x) and shell=True must be ignored."""\n'
        "import subprocess\n"
        "\n"
        "def run_report(cmd: str) -> None:\n"
        "    # Comment mentioning pickle.loads(data) must also be ignored\n"
        "    subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )

    req_file = workspace / "requirements.txt"
    req_file.write_text(
        "# Production dependencies\n"
        "fastapi==0.115.0\n"
        "PyYAML==5.3.1\n"
        "urllib3==1.26.5\n",
        encoding="utf-8",
    )

    private_key = ec.generate_private_key(ec.SECP256R1())
    spki_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_b64 = base64.b64encode(spki_der).decode("ascii")
    token_hash = hashlib.sha256(approval_token.encode("utf-8")).hexdigest()

    unsigned_scope = {
        "schema_version": "1.0.0",
        "scope_id": "scope-phase4-20261206",
        "owner_identity": "taha.udaipurwala@crs-forge.local",
        "authorized_project": "crs-forge-phase4-app",
        "trust_zone": "ZONE_0_DEFENSIVE_DEV",
        "allowed_targets": [workspace.as_posix()],
        "excluded_targets": [],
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
            "approval_reference": "CHG-2026-6001",
            "approved_at_utc": "2026-11-01T00:00:00Z",
            "max_approved_tier": 2,
            "approval_token_sha256": token_hash,
        },
        "constraints": {
            "max_requests_per_minute": 60,
            "allow_network_egress": False,
            "require_isolated_container": False,
        },
    }

    canonical_bytes = json.dumps(unsigned_scope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    der_sig = private_key.sign(canonical_bytes, ec.ECDSA(hashes.SHA256()))
    signed_scope = dict(unsigned_scope)
    signed_scope["signature"] = {
        "algorithm": "ECDSA_P256_SHA256",
        "key_id": "phase4-key-2026",
        "signature_base64": base64.b64encode(der_sig).decode("ascii"),
    }

    eval_epoch = int(datetime(2026, 12, 6, 15, 0, 0, tzinfo=timezone.utc).timestamp())
    return workspace, py_target, req_file, json.dumps(signed_scope), pub_b64, eval_epoch


def test_python_ast_scanner_ignores_comments_and_catches_real_sinks() -> None:
    """Verifies AST visitor flags real call sinks and ignores docstrings/comments."""
    sample_code = (
        '"""eval(1) and pickle.loads(b) inside docstring"""\n'
        "import hashlib\n"
        "# subprocess.run('ls', shell=True)\n"
        "def digest_password(pw: bytes) -> str:\n"
        "    return hashlib.md5(pw).hexdigest()\n"
    )
    scanner = PythonAstSecurityScanner()
    findings = scanner.scan_source(
        file_path="src/auth.py",
        source_text=sample_code,
        correlation_id="corr-ast-1",
    )
    assert len(findings) == 1
    assert findings[0].cwe_id == "CWE-327"
    assert findings[0].line_start == 5


def test_dependency_auditor_detects_vulnerable_pins_and_passes_upgraded() -> None:
    """Verifies DependencyAuditor flags PyYAML 5.3.1 & urllib3 1.26.5 and passes upgraded versions."""
    auditor = DependencyAuditor()
    vuln_findings = auditor.audit_requirements_text(
        manifest_path="requirements.txt",
        requirements_text="PyYAML==5.3.1\nurllib3==1.26.5\nfastapi==0.115.0\n",
        correlation_id="corr-dep-1",
    )
    assert len(vuln_findings) == 2
    assert {f.cwe_id for f in vuln_findings} == {"CWE-502", "CWE-200"}

    clean_findings = auditor.audit_requirements_text(
        manifest_path="requirements.txt",
        requirements_text="PyYAML==6.0.2\nurllib3==2.2.3\nfastapi==0.115.0\n",
        correlation_id="corr-dep-2",
    )
    assert len(clean_findings) == 0


def test_safe_patch_sandbox_apply_mismatch_and_rollback(tmp_path: Path) -> None:
    """Verifies atomic patch application, SHA-256 rollback, and fail-closed mismatch/traversal checks."""
    workspace = tmp_path / "sandbox_ws"
    workspace.mkdir(parents=True, exist_ok=True)
    target = workspace / "runner.py"
    original_content = "import subprocess\nsubprocess.run(cmd, shell=True)\n"
    target.write_text(original_content, encoding="utf-8")

    sandbox = SafePatchSandbox(workspace)
    diff = (
        "--- a/runner.py\n"
        "+++ b/runner.py\n"
        "@@ -2,1 +2,1 @@\n"
        "-subprocess.run(cmd, shell=True)\n"
        "+subprocess.run(cmd, shell=False)\n"
    )
    apply_res = sandbox.apply_unified_diff(target_file=target, unified_diff=diff)
    assert apply_res.applied is True
    assert "shell=False" in target.read_text(encoding="utf-8")

    with pytest.raises(PatchApplicationError):
        sandbox.apply_unified_diff(target_file=target, unified_diff=diff)

    outside_file = tmp_path / "outside.py"
    outside_file.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(PatchApplicationError):
        sandbox.apply_unified_diff(target_file=outside_file, unified_diff=diff)

    restored_hash = sandbox.rollback(apply_res.snapshot_id)
    assert restored_hash == apply_res.pre_patch_sha256
    assert target.read_text(encoding="utf-8") == original_content


def test_guard_mediated_phase4_tools_end_to_end(tmp_path: Path) -> None:
    """Verifies scan_ast_and_static, audit_dependencies, and apply_verified_patch via GuardClient."""
    workspace, py_target, req_file, signed_scope, pub_b64, eval_epoch = _build_phase4_fixture(tmp_path)
    audit_log = tmp_path / "p4_tools_audit.jsonl"
    ops_log = tmp_path / "p4_tools_ops.jsonl"

    with GuardClient(
        audit_log_path=audit_log,
        trusted_public_keys={"phase4-key-2026": pub_b64},
    ) as client:
        registry = PermissionAwareToolRegistry(client, StructuredLogger(ops_log))
        sandboxes = register_phase4_pipeline_tools(registry)
        scope = ScopeBinding(raw_scope_json=signed_scope, current_epoch_seconds=eval_epoch)

        scan_res = registry.invoke(
            tool_name="scan_ast_and_static",
            agent_id="vuln-analyst-01",
            agent_role=AgentRole.VULN_ANALYST,
            operator_id="taha.udaipurwala@crs-forge.local",
            correlation_id="corr-p4-1",
            trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
            project_id="crs-forge-phase4-app",
            target=py_target.as_posix(),
            arguments={"include_snippets": True},
            scope=scope,
        )
        assert scan_res.executed is True
        assert scan_res.output["findings_count"] == 1
        assert scan_res.output["findings"][0]["cwe_id"] == "CWE-78"

        dep_res = registry.invoke(
            tool_name="audit_dependencies",
            agent_id="vuln-analyst-01",
            agent_role=AgentRole.VULN_ANALYST,
            operator_id="taha.udaipurwala@crs-forge.local",
            correlation_id="corr-p4-2",
            trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
            project_id="crs-forge-phase4-app",
            target=req_file.as_posix(),
            arguments={"manifest_format": "requirements.txt"},
            scope=scope,
        )
        assert dep_res.executed is True
        assert dep_res.output["findings_count"] == 2

        patch_args = {
            "proposal_id": "PATCH-P4-001",
            "workspace_root": workspace.as_posix(),
            "unified_diff": (
                "--- a/src/service.py\n"
                "+++ b/src/service.py\n"
                "@@ -6,1 +6,1 @@\n"
                "-    subprocess.run(cmd, shell=True)\n"
                "+    subprocess.run(cmd, shell=False)\n"
            ),
        }
        denied_patch = registry.invoke(
            tool_name="apply_verified_patch",
            agent_id="patch-engineer-01",
            agent_role=AgentRole.PATCH_ENGINEER,
            operator_id="taha.udaipurwala@crs-forge.local",
            correlation_id="corr-p4-3",
            trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
            project_id="crs-forge-phase4-app",
            target=py_target.as_posix(),
            arguments=patch_args,
            scope=scope,
            approval_token=None,
        )
        assert denied_patch.executed is False
        assert denied_patch.deny_reason == "InvalidApprovalToken"

        applied_patch = registry.invoke(
            tool_name="apply_verified_patch",
            agent_id="patch-engineer-01",
            agent_role=AgentRole.PATCH_ENGINEER,
            operator_id="taha.udaipurwala@crs-forge.local",
            correlation_id="corr-p4-4",
            trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
            project_id="crs-forge-phase4-app",
            target=py_target.as_posix(),
            arguments=patch_args,
            scope=scope,
            approval_token="tier2-phase4-approved-2026",
        )
        assert applied_patch.executed is True
        assert "shell=False" in py_target.read_text(encoding="utf-8")
        assert len(sandboxes) == 1
        assert client.verify_audit_chain().valid is True


def test_fastapi_campaign_endpoint_executes_full_defensive_pipeline(tmp_path: Path) -> None:
    """Verifies POST /api/v1/campaigns/run orchestrates AST scans, dependency audits, and 6-agent pipeline."""
    _, py_target, req_file, signed_scope, pub_b64, eval_epoch = _build_phase4_fixture(tmp_path)
    audit_log = tmp_path / "api_camp_audit.jsonl"
    ops_log = tmp_path / "api_camp_ops.jsonl"

    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys={"phase4-key-2026": pub_b64},
    )

    with TestClient(app) as client:
        res = client.post(
            "/api/v1/campaigns/run",
            json={
                "correlation_id": "api-camp-p4-001",
                "operator_id": "taha.udaipurwala@crs-forge.local",
                "trust_zone": "ZONE_0_DEFENSIVE_DEV",
                "project_id": "crs-forge-phase4-app",
                "target_files": [py_target.as_posix()],
                "dependency_files": [req_file.as_posix()],
                "raw_scope_json": signed_scope,
                "current_epoch_seconds": eval_epoch,
                "approval_token": "tier2-phase4-approved-2026",
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "COMPLETED"
        assert body["safety_audit_passed"] is True
        assert body["ast_findings_count"] == 1
        assert body["dependency_findings_count"] == 2
        assert body["staged_patches_count"] == 1
        assert body["verified_patches_count"] == 1

        verify_res = client.get("/api/v1/audit/verify")
        assert verify_res.status_code == 200
        assert verify_res.json()["valid"] is True

    assert "tier2-phase4-approved-2026" not in ops_log.read_text(encoding="utf-8")
