"""Automated pytest suite verifying PermissionAwareToolRegistry fail-closed enforcement."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crs_forge.bridge.guard_client import GuardClient
from crs_forge.models.agent_messages import AgentRole
from crs_forge.models.guard_contracts import TrustZone
from crs_forge.telemetry.structured_logger import StructuredLogger
from crs_forge.tools import (
    PermissionAwareToolRegistry,
    ScopeBinding,
    register_builtin_tools,
)


def _build_lab_workspace_and_scope(
    tmp_path: Path,
    approval_token: str = "tier2-human-approved-2026",
) -> tuple[Path, Path, str, str, int]:
    """Creates a realistic lab workspace with an allowed source file and an excluded secrets dir."""
    workspace = tmp_path / "lab_app"
    src_dir = workspace / "src"
    secrets_dir = workspace / "secrets"
    src_dir.mkdir(parents=True, exist_ok=True)
    secrets_dir.mkdir(parents=True, exist_ok=True)

    main_cpp = src_dir / "main.cpp"
    main_cpp.write_text(
        "#include <cstring>\n"
        "void copy_user(const char* src) {\n"
        "    char buf[32];\n"
        "    std::strcpy(buf, src); // CWE-120\n"
        "}\n",
        encoding="utf-8",
    )

    secret_env = secrets_dir / "api.env"
    secret_env.write_text("PROD_API_SECRET=do-not-read\n", encoding="utf-8")

    private_key = ec.generate_private_key(ec.SECP256R1())
    spki_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_b64 = base64.b64encode(spki_der).decode("ascii")
    token_hash = hashlib.sha256(approval_token.encode("utf-8")).hexdigest()

    unsigned_scope = {
        "schema_version": "1.0.0",
        "scope_id": "scope-registry-test-20261206",
        "owner_identity": "taha.udaipurwala@crs-forge.local",
        "authorized_project": "crs-forge-lab-app",
        "trust_zone": "ZONE_0_DEFENSIVE_DEV",
        "allowed_targets": [workspace.as_posix()],
        "excluded_targets": [secrets_dir.as_posix()],
        "allowed_operations": ["CODE_REVIEW", "STATIC_ANALYSIS", "PATCH_GENERATION"],
        "valid_from_utc": "2026-11-01T00:00:00Z",
        "valid_until_utc": "2026-12-31T23:59:59Z",
        "human_approval": {
            "approved_by": "taha.udaipurwala@crs-forge.local",
            "approval_reference": "CHG-2026-4001",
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
        "key_id": "registry-key-2026",
        "signature_base64": base64.b64encode(der_sig).decode("ascii"),
    }

    eval_epoch = int(datetime(2026, 12, 6, 7, 30, 0, tzinfo=timezone.utc).timestamp())
    return main_cpp, secret_env, json.dumps(signed_scope), pub_b64, eval_epoch


def test_authorized_vuln_analyst_reads_allowed_source_with_audit_provenance(tmp_path: Path) -> None:
    """Verifies authorized Tier 0 read executes only after C++ Guard ALLOW and returns audit hash."""
    main_cpp, _, signed_scope, pub_b64, eval_epoch = _build_lab_workspace_and_scope(tmp_path)
    audit_log = tmp_path / "reg_audit.jsonl"
    ops_log = tmp_path / "reg_ops.jsonl"

    with GuardClient(
        audit_log_path=audit_log,
        trusted_public_keys={"registry-key-2026": pub_b64},
    ) as client:
        registry = PermissionAwareToolRegistry(client, StructuredLogger(ops_log))
        register_builtin_tools(registry)

        res = registry.invoke(
            tool_name="read_source_snippet",
            agent_id="vuln-analyst-01",
            agent_role=AgentRole.VULN_ANALYST,
            operator_id="taha.udaipurwala@crs-forge.local",
            correlation_id="corr-reg-001",
            trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
            project_id="crs-forge-lab-app",
            target=main_cpp.as_posix(),
            arguments={"start_line": 1, "end_line": 5},
            scope=ScopeBinding(raw_scope_json=signed_scope, current_epoch_seconds=eval_epoch),
        )

        assert res.executed is True
        assert res.status == "EXECUTED"
        assert "std::strcpy(buf, src);" in res.output["snippet"]
        assert len(res.guard_audit_entry_hash) == 64
        assert client.verify_audit_chain().valid is True


def test_blocks_unauthorized_role_and_injected_arguments_before_execution(tmp_path: Path) -> None:
    """Verifies role separation and Pydantic extra='forbid' block disallowed tool calls."""
    main_cpp, _, signed_scope, pub_b64, eval_epoch = _build_lab_workspace_and_scope(tmp_path)
    audit_log = tmp_path / "role_audit.jsonl"

    with GuardClient(
        audit_log_path=audit_log,
        trusted_public_keys={"registry-key-2026": pub_b64},
    ) as client:
        registry = PermissionAwareToolRegistry(client)
        register_builtin_tools(registry)

        role_denied = registry.invoke(
            tool_name="stage_unified_patch",
            agent_id="vuln-analyst-01",
            agent_role=AgentRole.VULN_ANALYST,
            operator_id="taha.udaipurwala@crs-forge.local",
            correlation_id="corr-role-001",
            trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
            project_id="crs-forge-lab-app",
            target=main_cpp.as_posix(),
            arguments={
                "finding_id": "FIND-1",
                "unified_diff": "--- a/main.cpp\n+++ b/main.cpp\n",
                "rationale": "Fix overflow",
            },
            scope=ScopeBinding(raw_scope_json=signed_scope, current_epoch_seconds=eval_epoch),
            approval_token="tier2-human-approved-2026",
        )
        assert role_denied.executed is False
        assert role_denied.deny_reason == "AgentRoleNotPermitted"

        arg_denied = registry.invoke(
            tool_name="read_source_snippet",
            agent_id="vuln-analyst-01",
            agent_role=AgentRole.VULN_ANALYST,
            operator_id="taha.udaipurwala@crs-forge.local",
            correlation_id="corr-arg-002",
            trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
            project_id="crs-forge-lab-app",
            target=main_cpp.as_posix(),
            arguments={"start_line": 1, "end_line": 5, "shell_exec": "whoami"},
            scope=ScopeBinding(raw_scope_json=signed_scope, current_epoch_seconds=eval_epoch),
        )
        assert arg_denied.executed is False
        assert arg_denied.deny_reason == "InvalidToolArguments"


def test_cpp_guard_blocks_excluded_secrets_and_enforces_tier2_token(tmp_path: Path) -> None:
    """Verifies C++ Guard blocks excluded paths and requires Tier 2 approval tokens for patches."""
    main_cpp, secret_env, signed_scope, pub_b64, eval_epoch = _build_lab_workspace_and_scope(tmp_path)
    audit_log = tmp_path / "guard_gate_audit.jsonl"
    ops_log = tmp_path / "guard_gate_ops.jsonl"

    with GuardClient(
        audit_log_path=audit_log,
        trusted_public_keys={"registry-key-2026": pub_b64},
    ) as client:
        registry = PermissionAwareToolRegistry(client, StructuredLogger(ops_log))
        register_builtin_tools(registry)
        scope = ScopeBinding(raw_scope_json=signed_scope, current_epoch_seconds=eval_epoch)

        excl_res = registry.invoke(
            tool_name="read_source_snippet",
            agent_id="vuln-analyst-01",
            agent_role=AgentRole.VULN_ANALYST,
            operator_id="taha.udaipurwala@crs-forge.local",
            correlation_id="corr-excl-001",
            trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
            project_id="crs-forge-lab-app",
            target=secret_env.as_posix(),
            arguments={"start_line": 1, "end_line": 10},
            scope=scope,
        )
        assert excl_res.executed is False
        assert excl_res.deny_reason == "TargetExplicitlyExcluded"

        patch_args = {
            "finding_id": "FIND-CWE120",
            "unified_diff": "--- a/src/main.cpp\n+++ b/src/main.cpp\n@@ -4,1 +4,1 @@\n-std::strcpy(buf, src);\n+strncpy_s(buf, sizeof(buf), src, _TRUNCATE);\n",
            "rationale": "Replace unbounded strcpy with bounded strncpy_s.",
        }
        no_tok_res = registry.invoke(
            tool_name="stage_unified_patch",
            agent_id="patch-engineer-01",
            agent_role=AgentRole.PATCH_ENGINEER,
            operator_id="taha.udaipurwala@crs-forge.local",
            correlation_id="corr-patch-002",
            trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
            project_id="crs-forge-lab-app",
            target=main_cpp.as_posix(),
            arguments=patch_args,
            scope=scope,
        )
        assert no_tok_res.executed is False
        assert no_tok_res.deny_reason == "InvalidApprovalToken"

        ok_tok_res = registry.invoke(
            tool_name="stage_unified_patch",
            agent_id="patch-engineer-01",
            agent_role=AgentRole.PATCH_ENGINEER,
            operator_id="taha.udaipurwala@crs-forge.local",
            correlation_id="corr-patch-003",
            trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
            project_id="crs-forge-lab-app",
            target=main_cpp.as_posix(),
            arguments=patch_args,
            scope=scope,
            approval_token="tier2-human-approved-2026",
        )
        assert ok_tok_res.executed is True
        assert ok_tok_res.status == "EXECUTED"
        assert ok_tok_res.output["staged"] is True
        assert client.verify_audit_chain().valid is True

    assert "tier2-human-approved-2026" not in ops_log.read_text(encoding="utf-8")
