from __future__ import annotations

import base64
import contextlib
import io
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crs_forge.pipeline.keyring_governance import generate_compliance_posture_report
from crs_forge.pipeline.patch_applier import sha256_file


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class EvidenceVerificationResult:
    valid: bool
    key_id: str
    bundle_id: str
    posture_status: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def export_signed_evidence_pack(
    *,
    bundle_id: str,
    key_id: str,
    private_key_path: str | Path,
    trusted_public_keys: dict[str, str],
    audit_log_path: str | Path,
    db_path: str | Path = "logs/campaigns.sqlite3",
    raw_scope_json: str | None = None,
    policy_path: str | Path | None = "logs/keyring_policy.json",
    operator_id: str = "compliance-officer@crs-forge.local",
) -> dict[str, Any]:
    """Builds and ECDSA-P256 signs a tamper-evident compliance & audit evidence bundle."""
    if key_id not in trusted_public_keys:
        raise ValueError(f"Signing key_id {key_id!r} is not active in trusted_public_keys.")

    audit_path = Path(audit_log_path)
    sqlite_path = Path(db_path)
    posture = generate_compliance_posture_report(
        trusted_public_keys=trusted_public_keys,
        audit_log_path=audit_path,
        db_path=sqlite_path,
        raw_scope_json=raw_scope_json,
        policy_path=policy_path,
    )

    unsigned_doc: dict[str, Any] = {
        "schema_version": "1.0.0",
        "bundle_type": "CRS_FORGE_SIGNED_COMPLIANCE_EVIDENCE",
        "bundle_id": bundle_id,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generated_by": operator_id,
        "artifact_digests": {
            "audit_log_path": audit_path.as_posix(),
            "audit_log_sha256": sha256_file(audit_path) if audit_path.is_file() else "",
            "campaign_db_path": sqlite_path.as_posix(),
            "campaign_db_sha256": sha256_file(sqlite_path) if sqlite_path.is_file() else "",
        },
        "posture_report": posture.to_dict(),
    }

    priv_bytes = Path(private_key_path).read_bytes()
    private_key = serialization.load_pem_private_key(priv_bytes, password=None)
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise ValueError("Private key must be an ECDSA P-256 key.")

    canonical_bytes = _canonical_json_bytes(unsigned_doc)
    raw_sig = private_key.sign(canonical_bytes, ec.ECDSA(hashes.SHA256()))
    sig_b64 = base64.b64encode(raw_sig).decode("ascii")

    signed_doc = dict(unsigned_doc)
    signed_doc["signature"] = {
        "algorithm": "ECDSA_P256_SHA256",
        "key_id": key_id,
        "signature_b64": sig_b64,
    }
    return signed_doc


def verify_signed_evidence_pack(
    *,
    evidence_doc: dict[str, Any],
    trusted_public_keys: dict[str, str],
) -> EvidenceVerificationResult:
    """Verifies the ECDSA P-256 signature of a compliance evidence pack fail-closed."""
    bundle_id = str(evidence_doc.get("bundle_id", "unknown-bundle"))
    posture_block = evidence_doc.get("posture_report") or {}
    posture_status = str(posture_block.get("posture_status", "UNKNOWN"))

    sig_block = evidence_doc.get("signature")
    if not isinstance(sig_block, dict):
        return EvidenceVerificationResult(
            valid=False,
            key_id="",
            bundle_id=bundle_id,
            posture_status=posture_status,
            reason="Missing signature block in evidence pack.",
        )

    algo = str(sig_block.get("algorithm", ""))
    key_id = str(sig_block.get("key_id", ""))
    sig_b64 = str(sig_block.get("signature_b64", ""))

    if algo != "ECDSA_P256_SHA256":
        return EvidenceVerificationResult(
            valid=False,
            key_id=key_id,
            bundle_id=bundle_id,
            posture_status=posture_status,
            reason=f"Unsupported signature algorithm: {algo!r}.",
        )

    pub_b64 = trusted_public_keys.get(key_id)
    if not pub_b64:
        return EvidenceVerificationResult(
            valid=False,
            key_id=key_id,
            bundle_id=bundle_id,
            posture_status=posture_status,
            reason=f"Key ID {key_id!r} is untrusted or revoked.",
        )

    unsigned_copy = {k: v for k, v in evidence_doc.items() if k != "signature"}
    canonical_bytes = _canonical_json_bytes(unsigned_copy)

    try:
        pub_key = serialization.load_der_public_key(base64.b64decode(pub_b64))
        if not isinstance(pub_key, ec.EllipticCurvePublicKey):
            raise ValueError("Loaded public key is not ECDSA.")
        pub_key.verify(base64.b64decode(sig_b64), canonical_bytes, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, Exception) as exc:
        return EvidenceVerificationResult(
            valid=False,
            key_id=key_id,
            bundle_id=bundle_id,
            posture_status=posture_status,
            reason=f"ECDSA signature verification failed: {exc}",
        )

    return EvidenceVerificationResult(
        valid=True,
        key_id=key_id,
        bundle_id=bundle_id,
        posture_status=posture_status,
        reason="Valid ECDSA P-256 compliance evidence signature.",
    )


def run_batch_ci_gate(
    *,
    manifest: dict[str, Any],
    default_trusted_keys: str | Path,
    default_operator_id: str,
    default_approval_token: str,
    db_path: str | Path = "logs/campaigns.sqlite3",
    audit_log_path: str | Path = "logs/cli_guard_audit.jsonl",
    ops_log_path: str | Path = "logs/cli_guard_ops.jsonl",
) -> dict[str, Any]:
    """Executes crs-forge ci-gate across multiple workspace entries in a batch manifest."""
    from crs_forge.cli.main import main as cli_main

    entries = manifest.get("targets") or []
    if not isinstance(entries, list) or not entries:
        raise ValueError("Batch manifest must contain a non-empty 'targets' list.")

    results: list[dict[str, Any]] = []
    passed_count = 0
    failed_count = 0

    for idx, entry in enumerate(entries, start=1):
        name = str(entry.get("name", f"target-{idx}"))
        scope_file = str(entry["scope_file"])
        trusted_keys = str(entry.get("trusted_keys", default_trusted_keys))
        operator_id = str(entry.get("operator_id", default_operator_id))
        approval_token = str(entry.get("approval_token", default_approval_token))
        fail_sev = str(entry.get("fail_on_severity", "HIGH"))

        argv = [
            "ci-gate",
            "--scope-file",
            scope_file,
            "--trusted-keys",
            trusted_keys,
            "--operator-id",
            operator_id,
            "--approval-token",
            approval_token,
            "--fail-on-severity",
            fail_sev,
            "--db-path",
            str(db_path),
            "--audit-log",
            str(audit_log_path),
            "--ops-log",
            str(ops_log_path),
        ]
        if entry.get("workspace_dir"):
            argv.extend(["--workspace-dir", str(entry["workspace_dir"])])
        for t in entry.get("target_files") or []:
            argv.extend(["--target", str(t)])
        if entry.get("allow_unpatched_findings"):
            argv.append("--allow-unpatched-findings")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(argv)

        raw_out = buf.getvalue().strip().splitlines()
        verdict_obj = json.loads(raw_out[-1]) if raw_out else {"passed": False, "exit_code": rc}
        target_passed = (rc == 0) and bool(verdict_obj.get("passed", False))
        if target_passed:
            passed_count += 1
        else:
            failed_count += 1

        results.append(
            {
                "name": name,
                "passed": target_passed,
                "exit_code": int(rc),
                "verdict": verdict_obj,
            }
        )

    overall_passed = failed_count == 0
    return {
        "batch_passed": overall_passed,
        "exit_code": 0 if overall_passed else 1,
        "total_targets": len(results),
        "passed_targets": passed_count,
        "failed_targets": failed_count,
        "results": results,
    }


def render_gitlab_ci_workflow(
    *,
    project_id: str,
    workspace_dir: str = ".",
    fail_on_severity: str = "HIGH",
    sarif_artifact_path: str = "artifacts/crs-forge.sarif",
    patch_artifact_path: str = "artifacts/crs-forge.patch",
) -> str:
    """Renders a hardened .gitlab-ci.yml pipeline executing crs-forge ci-gate from masked variables."""
    sev = fail_on_severity.strip().upper()
    if sev not in {"LOW", "MEDIUM", "HIGH", "CRITICAL", "NONE"}:
        raise ValueError(f"Unsupported fail_on_severity: {fail_on_severity!r}")

    return f"""stages:
  - security_gate

crs_forge_defensive_gate:
  stage: security_gate
  image: python:3.10-bookworm
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  before_script:
    - apt-get update && apt-get install -y --no-install-recommends cmake g++ libssl-dev
    - cmake -S cpp -B cpp/build -DCMAKE_BUILD_TYPE=Release
    - cmake --build cpp/build --config Release --parallel
    - python -m pip install --upgrade pip
    - pip install -e python
  script:
    - mkdir -p .crs-forge artifacts logs
    - printf '%s' "$CRS_FORGE_SCOPE_JSON" > .crs-forge/scope.signed.json
    - printf '%s' "$CRS_FORGE_TRUSTED_KEYS_JSON" > .crs-forge/trusted_keys.json
    - |
      crs-forge ci-gate \\
        --scope-file .crs-forge/scope.signed.json \\
        --trusted-keys .crs-forge/trusted_keys.json \\
        --operator-id "gitlab-ci@crs-forge.local" \\
        --approval-token "$CRS_FORGE_APPROVAL_TOKEN" \\
        --workspace-dir "{workspace_dir}" \\
        --fail-on-severity "{sev}" \\
        --sarif-out "{sarif_artifact_path}" \\
        --patch-out "{patch_artifact_path}"
  artifacts:
    when: always
    expire_in: 14 days
    paths:
      - "{sarif_artifact_path}"
      - "{patch_artifact_path}"
"""