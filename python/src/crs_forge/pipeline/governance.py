from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from crs_forge.bridge.guard_client import GuardClient
from crs_forge.models.guard_contracts import (
    ActionRequestModel,
    OperationCategory,
    TrustZone,
)


def _parse_iso8601_epoch(ts: str) -> int:
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


@dataclass(frozen=True)
class ScopeGovernanceReport:
    valid: bool
    scope_id: str
    authorized_project: str
    trust_zone: str
    key_id: str
    eval_epoch_seconds: int
    valid_until_epoch_seconds: int | None
    remaining_seconds: int | None
    expiring_soon: bool
    warn_within_hours: int
    max_approved_tier: int
    allowed_operations: list[str]
    allowed_targets: list[str]
    excluded_targets: list[str]
    guard_reason: str
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def inspect_signed_scope(
    *,
    raw_scope_json: str,
    trusted_public_keys: dict[str, str],
    audit_log_path: str | Path,
    operator_id: str = "governance-auditor@crs-forge.local",
    approval_token: str | None = None,
    eval_epoch_seconds: int | None = None,
    warn_within_hours: int = 72,
) -> ScopeGovernanceReport:
    """Verifies a signed scope through C++ Guard and evaluates TTL and policy posture."""
    now_epoch = (
        int(eval_epoch_seconds)
        if eval_epoch_seconds is not None
        else int(datetime.now(timezone.utc).timestamp())
    )
    now_utc_str = datetime.fromtimestamp(now_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    scope_obj = json.loads(raw_scope_json)
    scope_id = str(scope_obj.get("scope_id", "unknown-scope"))
    project_id = str(scope_obj.get("authorized_project", "unknown-project"))
    zone_str = str(scope_obj.get("trust_zone", "ZONE_0_DEFENSIVE_DEV"))
    sig_block = scope_obj.get("signature") or {}
    key_id = str(sig_block.get("key_id", ""))

    approval_block = scope_obj.get("human_approval") or {}
    max_tier = int(approval_block.get("max_approved_tier", scope_obj.get("max_approved_tier", 0)))

    allowed_ops = [str(op) for op in scope_obj.get("allowed_operations", [])]
    allowed_targets = [str(t) for t in scope_obj.get("allowed_targets", [])]
    excluded_targets = [str(t) for t in scope_obj.get("excluded_targets", [])]

    valid_until_raw = scope_obj.get("valid_until_utc") or scope_obj.get("valid_until")
    valid_until_epoch: int | None = None
    remaining_seconds: int | None = None
    if valid_until_raw:
        valid_until_epoch = _parse_iso8601_epoch(str(valid_until_raw))
        remaining_seconds = valid_until_epoch - now_epoch

    probe_op = OperationCategory.CODE_REVIEW
    for candidate in allowed_ops:
        try:
            probe_op = OperationCategory(candidate)
            break
        except ValueError:
            continue

    probe_target = allowed_targets[0] if allowed_targets else "."
    warnings: list[str] = []

    action_req = ActionRequestModel(
        correlation_id=f"gov-corr-{uuid.uuid4().hex[:12]}",
        agent_id="agent-governance-01",
        operator_id=operator_id,
        requested_zone=TrustZone(zone_str),
        project_id=project_id,
        operation=probe_op,
        target=probe_target,
        tool_name="inspect_signed_scope",
        tool_arguments_canonical="{}",
        approval_token=approval_token,
        nonce=f"gov-nonce-{uuid.uuid4().hex[:16]}",
        request_timestamp_utc=now_utc_str,
    )

    with GuardClient(
        audit_log_path=audit_log_path,
        trusted_public_keys=trusted_public_keys,
    ) as guard:
        decision = guard.authorize_from_scope_json(
            raw_scope_json=raw_scope_json,
            request=action_req.to_ffi_dict(),
            current_epoch_seconds=now_epoch,
        )

    expiring_soon = False
    if remaining_seconds is not None and remaining_seconds <= int(warn_within_hours) * 3600:
        expiring_soon = True
        if remaining_seconds > 0:
            warnings.append(
                f"Scope {scope_id!r} expires in {remaining_seconds}s "
                f"(within {warn_within_hours}h rotation threshold)."
            )
        else:
            warnings.append(f"Scope {scope_id!r} has expired.")

    if not excluded_targets:
        warnings.append("Scope defines zero excluded_targets; consider excluding .env and secrets paths.")

    constraints_block = scope_obj.get("constraints") or {}
    egress_enabled = bool(
        constraints_block.get("allow_network_egress", scope_obj.get("allow_network_egress", False))
    )
    if egress_enabled:
        warnings.append("Scope enables allow_network_egress=True; verify offline isolation requirements.")

    reason_text = decision.explanation or decision.deny_reason

    return ScopeGovernanceReport(
        valid=bool(decision.is_allowed),
        scope_id=scope_id,
        authorized_project=project_id,
        trust_zone=zone_str,
        key_id=key_id,
        eval_epoch_seconds=now_epoch,
        valid_until_epoch_seconds=valid_until_epoch,
        remaining_seconds=remaining_seconds,
        expiring_soon=expiring_soon,
        warn_within_hours=int(warn_within_hours),
        max_approved_tier=max_tier,
        allowed_operations=allowed_ops,
        allowed_targets=allowed_targets,
        excluded_targets=excluded_targets,
        guard_reason=str(reason_text),
        warnings=warnings,
    )


def render_github_actions_workflow(
    *,
    project_id: str,
    workspace_dir: str = ".",
    fail_on_severity: str = "HIGH",
    python_version: str = "3.10",
    sarif_artifact_path: str = "artifacts/crs-forge.sarif",
    patch_artifact_path: str = "artifacts/crs-forge.patch",
) -> str:
    """Renders a hardened GitHub Actions workflow executing crs-forge ci-gate with secret-backed scope."""
    sev = fail_on_severity.strip().upper()
    if sev not in {"LOW", "MEDIUM", "HIGH", "CRITICAL", "NONE"}:
        raise ValueError(f"Unsupported fail_on_severity: {fail_on_severity!r}")

    return f"""name: CRS-Forge Defensive Security Gate ({project_id})

on:
  pull_request:
    branches: [ main ]
  push:
    branches: [ main ]

permissions:
  contents: read
  security-events: write

jobs:
  crs-forge-gate:
    name: Scoped C++ Guard & Remediation Gate
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python {python_version}
        uses: actions/setup-python@v5
        with:
          python-version: "{python_version}"

      - name: Build C++ CRS-Forge Guard shared library
        run: |
          cmake -S cpp -B cpp/build -DCMAKE_BUILD_TYPE=Release
          cmake --build cpp/build --config Release --parallel

      - name: Install CRS-Forge Python package
        run: |
          python -m pip install --upgrade pip
          pip install -e python

      - name: Materialize signed scope and trusted keys from CI secrets
        env:
          CRS_FORGE_SCOPE_JSON: ${{{{ secrets.CRS_FORGE_SCOPE_JSON }}}}
          CRS_FORGE_TRUSTED_KEYS_JSON: ${{{{ secrets.CRS_FORGE_TRUSTED_KEYS_JSON }}}}
        run: |
          mkdir -p .crs-forge artifacts logs
          printf '%s' "$CRS_FORGE_SCOPE_JSON" > .crs-forge/scope.signed.json
          printf '%s' "$CRS_FORGE_TRUSTED_KEYS_JSON" > .crs-forge/trusted_keys.json

      - name: Run CRS-Forge CI Security Gate
        id: gate
        env:
          CRS_FORGE_APPROVAL_TOKEN: ${{{{ secrets.CRS_FORGE_APPROVAL_TOKEN }}}}
        run: |
          crs-forge ci-gate \
            --scope-file .crs-forge/scope.signed.json \
            --trusted-keys .crs-forge/trusted_keys.json \
            --operator-id "github-actions@crs-forge.local" \
            --approval-token "$CRS_FORGE_APPROVAL_TOKEN" \
            --workspace-dir "{workspace_dir}" \
            --fail-on-severity "{sev}" \
            --sarif-out "{sarif_artifact_path}" \
            --patch-out "{patch_artifact_path}"

      - name: Upload SARIF v2.1.0 findings to GitHub Code Scanning
        if: always() && hashFiles('{sarif_artifact_path}') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: "{sarif_artifact_path}"

      - name: Upload verified remediation patch bundle
        if: always() && hashFiles('{patch_artifact_path}') != ''
        uses: actions/upload-artifact@v4
        with:
          name: crs-forge-remediation-patch
          path: "{patch_artifact_path}"
          retention-days: 14
"""
