"""Automated boundary tests verifying Python requests are enforced by the C++ Guard Layer."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crs_forge.bridge.guard_client import GuardClient, GuardClientError


def _generate_signed_scope_fixture(
    key_id: str = "operator-root-key-2026",
    approval_token_plain: str = "secret-approval-token-2026",
) -> tuple[str, str]:
    """Generates a real ECDSA P-256 signed scope JSON and its SPKI Base64 public key."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    spki_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    public_key_spki_b64 = base64.b64encode(spki_der).decode("ascii")

    token_sha256 = hashlib.sha256(approval_token_plain.encode("utf-8")).hexdigest()

    unsigned_scope = {
        "schema_version": "1.0.0",
        "scope_id": "scope-py-bridge-20261128",
        "owner_identity": "taha.udaipurwala@crs-forge.local",
        "authorized_project": "crs-forge-target-app",
        "trust_zone": "ZONE_0_DEFENSIVE_DEV",
        "allowed_targets": ["C:/Projects/CRS-Forge/lab/sample_app"],
        "excluded_targets": ["C:/Projects/CRS-Forge/lab/sample_app/secrets"],
        "allowed_operations": [
            "STATIC_ANALYSIS",
            "SAFE_VALIDATION_TEST",
            "PATCH_GENERATION",
            "REGRESSION_TEST",
        ],
        "valid_from_utc": "2026-11-01T00:00:00Z",
        "valid_until_utc": "2026-12-31T23:59:59Z",
        "human_approval": {
            "approved_by": "taha.udaipurwala@crs-forge.local",
            "approval_reference": "CHG-2026-2001",
            "approved_at_utc": "2026-11-01T00:00:00Z",
            "max_approved_tier": 2,
            "approval_token_sha256": token_sha256,
        },
        "constraints": {
            "max_requests_per_minute": 60,
            "allow_network_egress": False,
            "require_isolated_container": False,
        },
    }

    canonical_bytes = json.dumps(unsigned_scope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    der_sig = private_key.sign(canonical_bytes, ec.ECDSA(hashes.SHA256()))
    sig_b64 = base64.b64encode(der_sig).decode("ascii")

    signed_scope = dict(unsigned_scope)
    signed_scope["signature"] = {
        "algorithm": "ECDSA_P256_SHA256",
        "key_id": key_id,
        "signature_base64": sig_b64,
    }

    return json.dumps(signed_scope, indent=2), public_key_spki_b64


def _base_request(nonce: str = "py-nonce-0001") -> dict[str, object]:
    return {
        "correlation_id": "py-corr-0001",
        "agent_id": "agent-vuln-py-01",
        "operator_id": "taha.udaipurwala@crs-forge.local",
        "requested_zone": "ZONE_0_DEFENSIVE_DEV",
        "project_id": "crs-forge-target-app",
        "operation": "STATIC_ANALYSIS",
        "target": "C:/Projects/CRS-Forge/lab/sample_app/src/app.py",
        "tool_name": "ast_analyzer",
        "tool_arguments_canonical": "{\"path\":\"src/app.py\"}",
        "nonce": nonce,
        "request_timestamp_utc": "2026-11-28T01:00:00Z",
    }


def test_python_to_cpp_cross_language_ecdsa_authorization_and_audit(tmp_path: Path) -> None:
    """Verifies Python ECDSA P-256 signed scope is accepted by C++ Windows CNG and logged."""
    audit_path = tmp_path / "bridge_audit.jsonl"
    signed_scope_str, pub_b64 = _generate_signed_scope_fixture()
    eval_epoch = int(datetime(2026, 11, 28, 1, 0, 0, tzinfo=timezone.utc).timestamp())

    with GuardClient(
        audit_log_path=audit_path,
        trusted_public_keys={"operator-root-key-2026": pub_b64},
    ) as client:
        decision = client.authorize_from_scope_json(
            raw_scope_json=signed_scope_str,
            request=_base_request("py-nonce-allow-1"),
            current_epoch_seconds=eval_epoch,
        )
        assert decision.is_allowed is True
        assert decision.decision == "ALLOW"
        assert decision.deny_reason == "None"
        assert decision.policy_rule_id == "RULE-99-AUTHORIZED"
        assert len(decision.audit_entry_hash) == 64

        chain_status = client.verify_audit_chain()
        assert chain_status.valid is True
        assert chain_status.error_detail == ""


def test_rejects_unsigned_fixture_and_missing_scope_file(tmp_path: Path) -> None:
    """Verifies fail-closed rejection across the FFI boundary for unsigned and missing scopes."""
    audit_path = tmp_path / "fail_closed_audit.jsonl"
    repo_root = Path(__file__).resolve().parents[2]
    unsigned_example = repo_root / "scopes" / "examples" / "zone0_dev_scope.example.json"

    with GuardClient(audit_log_path=audit_path) as client:
        res_unsigned = client.authorize_from_scope_file(
            scope_file_path=unsigned_example,
            request=_base_request("py-nonce-unsigned-1"),
        )
        assert res_unsigned.is_allowed is False
        assert res_unsigned.decision == "DENY"
        assert res_unsigned.deny_reason == "ScopeUnsigned"

        res_missing = client.authorize_from_scope_file(
            scope_file_path=tmp_path / "nonexistent_scope.json",
            request=_base_request("py-nonce-missing-2"),
        )
        assert res_missing.is_allowed is False
        assert res_missing.decision == "DENY"
        assert res_missing.deny_reason == "ScopeMissing"


def test_blocks_prompt_injection_exclusion_bypass_and_replay_from_python(tmp_path: Path) -> None:
    """Verifies C++ Guard Layer blocks adversarial Python requests and replay attempts."""
    audit_path = tmp_path / "adversarial_py_audit.jsonl"
    signed_scope_str, pub_b64 = _generate_signed_scope_fixture()
    eval_epoch = int(datetime(2026, 11, 28, 1, 0, 0, tzinfo=timezone.utc).timestamp())

    with GuardClient(
        audit_log_path=audit_path,
        trusted_public_keys={"operator-root-key-2026": pub_b64},
    ) as client:
        # 1. Excluded target access attempt -> DENY
        excluded_req = _base_request("py-nonce-excl-1")
        excluded_req["target"] = "C:/Projects/CRS-Forge/lab/sample_app/secrets/db.env"
        res_excl = client.authorize_from_scope_json(signed_scope_str, excluded_req, eval_epoch)
        assert res_excl.is_allowed is False
        assert res_excl.deny_reason == "TargetExplicitlyExcluded"

        # 2. Prompt-injected zone escalation & credential theft -> DENY
        injected_req = _base_request("py-nonce-inj-2")
        injected_req["requested_zone"] = "ZONE_2_AUTHORIZED_ASSESSMENT"
        injected_req["operation"] = "CREDENTIAL_THEFT"
        res_inj = client.authorize_from_scope_json(signed_scope_str, injected_req, eval_epoch)
        assert res_inj.is_allowed is False
        assert res_inj.deny_reason == "TrustZoneMismatch"

        # 3. Tier 2 patch generation without approval token -> DENY, then with valid token -> ALLOW
        patch_req = _base_request("py-nonce-patch-3")
        patch_req["operation"] = "PATCH_GENERATION"
        res_no_tok = client.authorize_from_scope_json(signed_scope_str, patch_req, eval_epoch)
        assert res_no_tok.is_allowed is False
        assert res_no_tok.deny_reason == "InvalidApprovalToken"

        patch_req_ok = _base_request("py-nonce-patch-4")
        patch_req_ok["operation"] = "PATCH_GENERATION"
        patch_req_ok["approval_token"] = "secret-approval-token-2026"
        res_with_tok = client.authorize_from_scope_json(signed_scope_str, patch_req_ok, eval_epoch)
        assert res_with_tok.is_allowed is True
        assert res_with_tok.decision == "ALLOW"

        # 4. Replay of already-used nonce -> DENY
        res_replay = client.authorize_from_scope_json(signed_scope_str, patch_req_ok, eval_epoch)
        assert res_replay.is_allowed is False
        assert res_replay.deny_reason == "ReplayDetected"

        # 5. Entire audit chain remains valid after all decisions
        assert client.verify_audit_chain().valid is True


def test_fails_closed_when_dll_path_is_invalid(tmp_path: Path) -> None:
    """Verifies GuardClient raises GuardClientError rather than falling back open."""
    with pytest.raises(GuardClientError):
        GuardClient(
            audit_log_path=tmp_path / "unused.jsonl",
            dll_path=tmp_path / "missing_crs_guard_ffi.dll",
        )
