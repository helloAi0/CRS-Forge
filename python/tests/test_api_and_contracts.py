"""Automated pytest suite verifying Pydantic v2 contracts, secret redaction, and FastAPI endpoints."""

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
from pydantic import ValidationError

from crs_forge.api.app import create_app
from crs_forge.models.agent_messages import (
    AgentMessageEnvelope,
    AgentRole,
    MessageKind,
    PatchProposal,
    SeverityLevel,
    VulnerabilityFinding,
)
from crs_forge.models.guard_contracts import ActionRequestModel, TrustZone
from crs_forge.telemetry.structured_logger import StructuredLogger


def _make_signed_scope(
    key_id: str = "api-test-key-2026",
    approval_token: str = "top-secret-tier2-token",
) -> tuple[str, str]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    spki_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_b64 = base64.b64encode(spki_der).decode("ascii")
    token_hash = hashlib.sha256(approval_token.encode("utf-8")).hexdigest()

    unsigned_scope = {
        "schema_version": "1.0.0",
        "scope_id": "scope-api-test-20261206",
        "owner_identity": "taha.udaipurwala@crs-forge.local",
        "authorized_project": "crs-forge-target-app",
        "trust_zone": "ZONE_0_DEFENSIVE_DEV",
        "allowed_targets": ["C:/Projects/CRS-Forge/lab/sample_app"],
        "excluded_targets": ["C:/Projects/CRS-Forge/lab/sample_app/secrets"],
        "allowed_operations": ["STATIC_ANALYSIS", "PATCH_GENERATION"],
        "valid_from_utc": "2026-11-01T00:00:00Z",
        "valid_until_utc": "2026-12-31T23:59:59Z",
        "human_approval": {
            "approved_by": "taha.udaipurwala@crs-forge.local",
            "approval_reference": "CHG-2026-3001",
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
        "key_id": key_id,
        "signature_base64": base64.b64encode(der_sig).decode("ascii"),
    }
    return json.dumps(signed_scope), pub_b64


def _valid_request_dict(nonce: str = "api-nonce-0001") -> dict[str, object]:
    return {
        "correlation_id": "api-corr-0001",
        "agent_id": "agent-vuln-01",
        "operator_id": "taha.udaipurwala@crs-forge.local",
        "requested_zone": "ZONE_0_DEFENSIVE_DEV",
        "project_id": "crs-forge-target-app",
        "operation": "STATIC_ANALYSIS",
        "target": "C:/Projects/CRS-Forge/lab/sample_app/src/main.cpp",
        "tool_name": "clang_static_analyzer",
        "tool_arguments_canonical": "{\"file\":\"src/main.cpp\"}",
        "nonce": nonce,
        "request_timestamp_utc": "2026-12-06T05:30:00Z",
    }


def test_pydantic_forbids_unknown_fields_and_invalid_enums() -> None:
    """Verifies ActionRequestModel rejects injected extra keys and unknown enums."""
    injected = _valid_request_dict("api-nonce-inject-1")
    injected["bypass_guard"] = True
    with pytest.raises(ValidationError):
        ActionRequestModel.model_validate(injected)

    bad_zone = _valid_request_dict("api-nonce-zone-2")
    bad_zone["requested_zone"] = "ZONE_99_ADMIN"
    with pytest.raises(ValidationError):
        ActionRequestModel.model_validate(bad_zone)


def test_agent_message_contracts_validate_findings_and_patches() -> None:
    """Verifies inter-agent message envelopes, findings, and patch proposals enforce schemas."""
    finding = VulnerabilityFinding(
        finding_id="FIND-001",
        cwe_id="CWE-120",
        severity=SeverityLevel.HIGH,
        file_path="src/parser.cpp",
        line_start=42,
        line_end=48,
        summary="Unbounded memcpy on stack buffer.",
        evidence_snippet="memcpy(buf, input, len);",
        confidence=0.94,
    )
    patch = PatchProposal(
        proposal_id="PATCH-001",
        finding_id=finding.finding_id,
        target_file="src/parser.cpp",
        unified_diff="--- a/src/parser.cpp\n+++ b/src/parser.cpp\n@@ -42,1 +42,2 @@\n+if (len >= sizeof(buf)) return false;\n",
        rationale="Enforce destination buffer bounds check prior to copy.",
    )
    envelope = AgentMessageEnvelope(
        message_id="MSG-001",
        correlation_id="api-corr-0001",
        sender_role=AgentRole.PATCH_ENGINEER,
        recipient_role=AgentRole.SAFETY_AUDITOR,
        message_kind=MessageKind.PATCH_PROPOSAL,
        trust_zone=TrustZone.ZONE_0_DEFENSIVE_DEV,
        timestamp_utc="2026-12-06T05:30:00Z",
        payload=patch.model_dump(),
        guard_audit_event_id="audit-1-api-corr-0001",
    )
    assert envelope.sender_role == AgentRole.PATCH_ENGINEER
    assert envelope.payload["proposal_id"] == "PATCH-001"


def test_structured_logger_redacts_approval_tokens_and_secrets(tmp_path: Path) -> None:
    """Verifies StructuredLogger never writes plaintext approval tokens to disk."""
    ops_log = tmp_path / "ops.jsonl"
    logger = StructuredLogger(ops_log)
    logger.log_event(
        event_type="token_redaction_test",
        correlation_id="corr-redact-1",
        details={
            "approval_token": "super-secret-plaintext-token",
            "nested": {"private_key": "MIIEvQIBADANBg...", "safe_field": "visible"},
        },
    )
    raw_disk_text = ops_log.read_text(encoding="utf-8")
    assert "super-secret-plaintext-token" not in raw_disk_text
    assert "MIIEvQIBADANBg..." not in raw_disk_text
    assert "[REDACTED]" in raw_disk_text
    assert "visible" in raw_disk_text


def test_fastapi_authorize_json_allow_deny_and_token_redaction(tmp_path: Path) -> None:
    """End-to-end HTTP test verifying FastAPI + Pydantic + C++ GuardEngine + Telemetry."""
    audit_log = tmp_path / "api_audit.jsonl"
    ops_log = tmp_path / "api_ops.jsonl"
    signed_scope, pub_b64 = _make_signed_scope(approval_token="top-secret-tier2-token")
    eval_epoch = int(datetime(2026, 12, 6, 5, 30, 0, tzinfo=timezone.utc).timestamp())

    app = create_app(
        audit_log_path=audit_log,
        operational_log_path=ops_log,
        trusted_public_keys={"api-test-key-2026": pub_b64},
    )

    with TestClient(app) as client:
        # 1. Health check reports bridge ready and valid chain
        health_res = client.get("/health")
        assert health_res.status_code == 200
        assert health_res.json()["guard_bridge_ready"] is True

        # 2. Authorized read-only STATIC_ANALYSIS -> HTTP 200 ALLOW
        allow_res = client.post(
            "/api/v1/authorize/json",
            json={
                "raw_scope_json": signed_scope,
                "request": _valid_request_dict("api-nonce-allow-1"),
                "current_epoch_seconds": eval_epoch,
            },
        )
        assert allow_res.status_code == 200
        allow_body = allow_res.json()
        assert allow_body["decision"] == "ALLOW"
        assert allow_body["is_allowed"] is True
        assert len(allow_body["audit_entry_hash"]) == 64

        # 3. Tier 2 PATCH_GENERATION without approval token -> HTTP 403 DENY
        no_tok_req = _valid_request_dict("api-nonce-notok-2")
        no_tok_req["operation"] = "PATCH_GENERATION"
        deny_res = client.post(
            "/api/v1/authorize/json",
            json={
                "raw_scope_json": signed_scope,
                "request": no_tok_req,
                "current_epoch_seconds": eval_epoch,
            },
        )
        assert deny_res.status_code == 403
        assert deny_res.json()["decision"] == "DENY"
        assert deny_res.json()["deny_reason"] == "InvalidApprovalToken"

        # 4. Tier 2 PATCH_GENERATION with valid approval token -> HTTP 200 ALLOW
        ok_tok_req = _valid_request_dict("api-nonce-oktok-3")
        ok_tok_req["operation"] = "PATCH_GENERATION"
        ok_tok_req["approval_token"] = "top-secret-tier2-token"
        ok_tok_res = client.post(
            "/api/v1/authorize/json",
            json={
                "raw_scope_json": signed_scope,
                "request": ok_tok_req,
                "current_epoch_seconds": eval_epoch,
            },
        )
        assert ok_tok_res.status_code == 200
        assert ok_tok_res.json()["decision"] == "ALLOW"

        # 5. Replay of same nonce -> HTTP 403 ReplayDetected
        replay_res = client.post(
            "/api/v1/authorize/json",
            json={
                "raw_scope_json": signed_scope,
                "request": ok_tok_req,
                "current_epoch_seconds": eval_epoch,
            },
        )
        assert replay_res.status_code == 403
        assert replay_res.json()["deny_reason"] == "ReplayDetected"

        # 6. Audit chain verification endpoint confirms unbroken SHA-256 chain
        verify_res = client.get("/api/v1/audit/verify")
        assert verify_res.status_code == 200
        assert verify_res.json()["valid"] is True

    # 7. Confirm raw approval token never leaked to operational telemetry log
    ops_text = ops_log.read_text(encoding="utf-8")
    assert "top-secret-tier2-token" not in ops_text
    assert "[REDACTED]" in ops_text


def test_fastapi_authorize_file_rejects_unsigned_example_scope(tmp_path: Path) -> None:
    """Verifies /api/v1/authorize/file fails closed with HTTP 403 on unsigned scopes."""
    audit_log = tmp_path / "file_audit.jsonl"
    ops_log = tmp_path / "file_ops.jsonl"
    repo_root = Path(__file__).resolve().parents[2]
    unsigned_example = repo_root / "scopes" / "examples" / "zone0_dev_scope.example.json"

    app = create_app(audit_log_path=audit_log, operational_log_path=ops_log)
    with TestClient(app) as client:
        res = client.post(
            "/api/v1/authorize/file",
            json={
                "scope_file_path": str(unsigned_example),
                "request": _valid_request_dict("api-nonce-file-1"),
            },
        )
        assert res.status_code == 403
        body = res.json()
        assert body["decision"] == "DENY"
        assert body["deny_reason"] == "ScopeUnsigned"
