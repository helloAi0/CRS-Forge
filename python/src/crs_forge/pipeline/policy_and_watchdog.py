from __future__ import annotations

import html
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from crs_forge.bridge.guard_client import GuardClient, _discover_default_dll_path
from crs_forge.pipeline.keyring_governance import (
    SecurityPostureReport,
    generate_compliance_posture_report,
)
from crs_forge.pipeline.patch_applier import read_audit_chain_anchor, sha256_file


@dataclass(frozen=True)
class PolicyEvaluationResult:
    passed: bool
    exit_code: int
    policy_name: str
    evaluated_rules: list[str]
    violations: list[str]
    posture_status: str
    posture_score: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class IntegrityVerificationResult:
    valid: bool
    exit_code: int
    checked_at_utc: str
    checked_artifacts_count: int
    audit_chain_valid: bool
    audit_entry_count: int
    violations: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def evaluate_policy_as_code(
    *,
    policy_doc: dict[str, Any],
    posture: SecurityPostureReport,
    raw_scope_json: str | None = None,
) -> PolicyEvaluationResult:
    """Evaluates a declarative JSON compliance policy against SecurityPostureReport and scope posture."""
    policy_name = str(policy_doc.get("policy_name", "default-enterprise-policy"))
    rules = policy_doc.get("rules") if isinstance(policy_doc.get("rules"), dict) else policy_doc

    evaluated: list[str] = []
    violations: list[str] = []

    min_score = int(rules.get("min_posture_score", 80))
    evaluated.append(f"min_posture_score >= {min_score}")
    if posture.posture_score < min_score:
        violations.append(
            f"Posture score {posture.posture_score} is below required minimum {min_score}."
        )

    req_chain = bool(rules.get("require_audit_chain_valid", True))
    evaluated.append(f"require_audit_chain_valid == {req_chain}")
    if req_chain and not posture.audit_chain_valid:
        violations.append(f"C++ Guard audit chain is invalid: {posture.audit_chain_detail}")

    scope_gov = posture.scope_governance
    req_scope = bool(rules.get("require_scope_valid", scope_gov is not None))
    evaluated.append(f"require_scope_valid == {req_scope}")
    if req_scope:
        if scope_gov is None:
            violations.append("Policy requires a validated scope, but no scope was supplied.")
        elif not bool(scope_gov.get("valid", False)):
            violations.append(
                f"Signed scope failed C++ Guard validation: {scope_gov.get('guard_reason', 'DENIED')}"
            )

    if rules.get("min_scope_remaining_hours") is not None and scope_gov is not None:
        min_hours = int(rules["min_scope_remaining_hours"])
        evaluated.append(f"min_scope_remaining_hours >= {min_hours}")
        rem_sec = scope_gov.get("remaining_seconds")
        if rem_sec is None or int(rem_sec) < min_hours * 3600:
            violations.append(
                f"Scope remaining TTL ({rem_sec}s) is below required {min_hours}h ({min_hours * 3600}s)."
            )

    if rules.get("max_allowed_tier") is not None and scope_gov is not None:
        max_tier = int(rules["max_allowed_tier"])
        evaluated.append(f"max_allowed_tier <= {max_tier}")
        actual_tier = int(scope_gov.get("max_approved_tier", 0))
        if actual_tier > max_tier:
            violations.append(
                f"Scope max_approved_tier ({actual_tier}) exceeds policy limit ({max_tier})."
            )

    req_exclusions = [str(s) for s in (rules.get("required_excluded_substrings") or [])]
    if req_exclusions and scope_gov is not None:
        evaluated.append(f"required_excluded_substrings contains {req_exclusions}")
        excluded_list = [str(x).lower() for x in (scope_gov.get("excluded_targets") or [])]
        for sub in req_exclusions:
            if not any(sub.lower() in ex for ex in excluded_list):
                violations.append(
                    f"Scope excluded_targets missing mandatory exclusion matching {sub!r}."
                )

    if bool(rules.get("forbid_network_egress", True)) and raw_scope_json:
        evaluated.append("forbid_network_egress == True")
        scope_obj = json.loads(raw_scope_json)
        constraints = scope_obj.get("constraints") or {}
        if bool(constraints.get("allow_network_egress", scope_obj.get("allow_network_egress", False))):
            violations.append("Scope enables allow_network_egress=True, violating offline policy.")

    if rules.get("max_rolled_back_releases") is not None:
        max_rb = int(rules["max_rolled_back_releases"])
        evaluated.append(f"max_rolled_back_releases <= {max_rb}")
        actual_rb = int(posture.release_metrics.get("rolled_back_releases", 0))
        if actual_rb > max_rb:
            violations.append(
                f"Rolled-back release count ({actual_rb}) exceeds policy maximum ({max_rb})."
            )

    passed = len(violations) == 0
    return PolicyEvaluationResult(
        passed=passed,
        exit_code=0 if passed else 1,
        policy_name=policy_name,
        evaluated_rules=evaluated,
        violations=violations,
        posture_status=posture.posture_status,
        posture_score=posture.posture_score,
    )


def capture_integrity_baseline(
    *,
    baseline_id: str,
    trusted_keys_path: str | Path,
    audit_log_path: str | Path,
    db_path: str | Path = "logs/campaigns.sqlite3",
    policy_path: str | Path | None = "logs/keyring_policy.json",
    scope_paths: list[str | Path] | None = None,
    watch_files: list[str | Path] | None = None,
    include_guard_dll: bool = True,
) -> dict[str, Any]:
    """Captures a SHA-256 baseline manifest of CRS-Forge ledgers, keys, DLL, and watched files."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    tk_path = Path(trusted_keys_path)
    audit_path = Path(audit_log_path)
    sqlite_path = Path(db_path)

    tracked: list[tuple[str, Path]] = [
        ("trusted_keys", tk_path),
        ("audit_log", audit_path),
        ("campaign_db", sqlite_path),
    ]
    if policy_path is not None:
        tracked.append(("keyring_policy", Path(policy_path)))
    if include_guard_dll:
        dll_path = _discover_default_dll_path()
        if dll_path.is_file():
            tracked.append(("cpp_guard_dll", dll_path))
    for idx, sp in enumerate(scope_paths or [], start=1):
        tracked.append((f"signed_scope_{idx}", Path(sp)))
    for idx, wf in enumerate(watch_files or [], start=1):
        tracked.append((f"watched_file_{idx}", Path(wf)))

    artifacts: list[dict[str, Any]] = []
    for label, path_obj in tracked:
        exists = path_obj.is_file()
        artifacts.append(
            {
                "label": label,
                "path": path_obj.as_posix(),
                "exists": exists,
                "sha256": sha256_file(path_obj) if exists else "",
                "size_bytes": path_obj.stat().st_size if exists else 0,
            }
        )

    trusted_keys = (
        json.loads(tk_path.read_text(encoding="utf-8")) if tk_path.is_file() else {}
    )
    anchor = read_audit_chain_anchor(audit_path)
    with GuardClient(
        audit_log_path=audit_path,
        trusted_public_keys=trusted_keys,
    ) as guard:
        chain_status = guard.verify_audit_chain()

    return {
        "schema_version": "1.0.0",
        "baseline_type": "CRS_FORGE_INTEGRITY_BASELINE",
        "baseline_id": baseline_id,
        "captured_at_utc": now_utc,
        "audit_log_path": audit_path.as_posix(),
        "trusted_keys_path": tk_path.as_posix(),
        "audit_chain_valid_at_capture": bool(chain_status.valid),
        "audit_entry_count_at_capture": int(anchor.get("entry_count", 0)),
        "artifacts": artifacts,
    }


def verify_integrity_baseline(
    *,
    baseline_doc: dict[str, Any],
    allow_audit_log_growth: bool = True,
) -> IntegrityVerificationResult:
    """Verifies live filesystem hashes and C++ Guard audit chain monotonicity against a baseline."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    violations: list[str] = []

    artifacts = baseline_doc.get("artifacts") or []
    audit_path = Path(str(baseline_doc.get("audit_log_path", "logs/cli_guard_audit.jsonl")))
    tk_path = Path(str(baseline_doc.get("trusted_keys_path", "")))

    for item in artifacts:
        label = str(item.get("label", "artifact"))
        p = Path(str(item["path"]))
        expected_exists = bool(item.get("exists", False))
        expected_sha = str(item.get("sha256", ""))
        actual_exists = p.is_file()

        if expected_exists and not actual_exists:
            violations.append(f"MISSING_FILE ({label}): {p.as_posix()} no longer exists.")
            continue
        if not expected_exists and actual_exists:
            violations.append(f"UNEXPECTED_FILE ({label}): {p.as_posix()} was created after baseline.")
            continue
        if expected_exists and actual_exists:
            if allow_audit_log_growth and label == "audit_log":
                continue
            actual_sha = sha256_file(p)
            if actual_sha != expected_sha:
                violations.append(
                    f"HASH_DRIFT ({label}): {p.as_posix()} expected {expected_sha[:16]}..., got {actual_sha[:16]}..."
                )

    trusted_keys = (
        json.loads(tk_path.read_text(encoding="utf-8")) if tk_path.is_file() else {}
    )
    anchor = read_audit_chain_anchor(audit_path)
    actual_entries = int(anchor.get("entry_count", 0))
    baseline_entries = int(baseline_doc.get("audit_entry_count_at_capture", 0))

    with GuardClient(
        audit_log_path=audit_path,
        trusted_public_keys=trusted_keys,
    ) as guard:
        chain_status = guard.verify_audit_chain()

    if not chain_status.valid:
        violations.append(
            f"AUDIT_CHAIN_INVALID: C++ Guard hash chain failed ({chain_status.error_detail})."
        )
    if actual_entries < baseline_entries:
        violations.append(
            f"AUDIT_LOG_TRUNCATED: entry count dropped from {baseline_entries} to {actual_entries}."
        )

    valid = len(violations) == 0
    return IntegrityVerificationResult(
        valid=valid,
        exit_code=0 if valid else 1,
        checked_at_utc=now_utc,
        checked_artifacts_count=len(artifacts),
        audit_chain_valid=bool(chain_status.valid),
        audit_entry_count=actual_entries,
        violations=violations,
    )


def render_executive_dashboard_html(report: SecurityPostureReport) -> str:
    """Renders a self-contained HTML executive security posture and governance dashboard."""
    status_esc = html.escape(report.posture_status)
    eval_esc = html.escape(report.evaluated_at_utc)
    badge_color = (
        "#16a34a"
        if report.posture_status == "COMPLIANT"
        else ("#d97706" if report.posture_status == "ATTENTION_REQUIRED" else "#dc2626")
    )

    active_keys_html = "".join(
        f"<li><code>{html.escape(k)}</code></li>" for k in report.active_key_ids
    ) or "<li><em>None</em></li>"
    revoked_keys_html = "".join(
        f"<li><code>{html.escape(k)}</code></li>" for k in report.revoked_key_ids
    ) or "<li><em>None</em></li>"
    advisories_html = "".join(
        f"<li>{html.escape(item)}</li>" for item in report.findings_and_recommendations
    ) or "<li>All cryptographic, keyring, and ledger checks passed.</li>"

    scope_section = "<p><em>No active scope inspected.</em></p>"
    if report.scope_governance:
        sg = report.scope_governance
        scope_section = (
            f"<ul>"
            f"<li><strong>Scope ID:</strong> <code>{html.escape(str(sg.get('scope_id', '')))}</code></li>"
            f"<li><strong>Project:</strong> <code>{html.escape(str(sg.get('authorized_project', '')))}</code></li>"
            f"<li><strong>Trust Zone:</strong> <code>{html.escape(str(sg.get('trust_zone', '')))}</code></li>"
            f"<li><strong>Max Approved Tier:</strong> {int(sg.get('max_approved_tier', 0))}</li>"
            f"<li><strong>Remaining TTL (s):</strong> {html.escape(str(sg.get('remaining_seconds')))}</li>"
            f"</ul>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>CRS-Forge Executive Governance Dashboard</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 2rem; }}
    .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #334155; padding-bottom: 1rem; }}
    .badge {{ background: {badge_color}; color: #fff; padding: 0.4rem 0.9rem; border-radius: 999px; font-weight: 700; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 1rem; margin-top: 1.5rem; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 0.75rem; padding: 1.25rem; }}
    h1, h2 {{ margin: 0 0 0.75rem 0; }}
    code {{ background: #0f172a; padding: 0.15rem 0.4rem; border-radius: 0.25rem; color: #38bdf8; }}
    table {{ width: 100%; border-collapse: collapse; }}
    td, th {{ text-align: left; padding: 0.4rem; border-bottom: 1px solid #334155; }}
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1>CRS-Forge Executive Security &amp; Governance Dashboard</h1>
      <div>Evaluated at UTC: <code>{eval_esc}</code></div>
    </div>
    <div class="badge">{status_esc} ({report.posture_score}/100)</div>
  </div>
  <div class="grid">
    <div class="card">
      <h2>C++ Guard Audit Chain</h2>
      <p>Status: <strong>{'VALID' if report.audit_chain_valid else 'INVALID'}</strong></p>
      <p>Hash-Chained Entries: <strong>{report.audit_entry_count}</strong></p>
    </div>
    <div class="card">
      <h2>ECDSA P-256 Keyring</h2>
      <p><strong>Active Keys:</strong></p><ul>{active_keys_html}</ul>
      <p><strong>Revoked Keys:</strong></p><ul>{revoked_keys_html}</ul>
    </div>
    <div class="card">
      <h2>Active Scope Governance</h2>
      {scope_section}
    </div>
    <div class="card">
      <h2>Campaign &amp; Release Metrics</h2>
      <table>
        <tr><th>Metric</th><th>Count</th></tr>
        <tr><td>Total Campaigns</td><td>{report.campaign_metrics['total_campaigns']}</td></tr>
        <tr><td>Verified Patches</td><td>{report.campaign_metrics['total_verified_patches']}</td></tr>
        <tr><td>Active Releases</td><td>{report.release_metrics['active_releases']}</td></tr>
        <tr><td>Rolled-Back Releases</td><td>{report.release_metrics['rolled_back_releases']}</td></tr>
      </table>
    </div>
  </div>
  <div class="card" style="margin-top: 1rem;">
    <h2>Governance Advisories</h2>
    <ul>{advisories_html}</ul>
  </div>
</body>
</html>
"""