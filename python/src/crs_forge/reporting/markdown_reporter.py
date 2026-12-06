"""Executive Markdown security report generator for CRS-Forge campaigns."""

from __future__ import annotations

from typing import Any, Mapping, Sequence


def render_campaign_markdown(
    *,
    correlation_id: str,
    created_at_utc: str,
    operator_id: str,
    project_id: str,
    trust_zone: str,
    status: str,
    safety_audit_passed: bool,
    audit_chain_valid: bool,
    report_sha256: str,
    findings: Sequence[Mapping[str, Any]],
    staged_patches: Sequence[Mapping[str, Any]],
    guard_rejections_count: int,
) -> str:
    """Renders a deterministic Markdown security assessment report."""
    lines: list[str] = [
        f"# CRS-Forge Defensive Security Assessment — `{correlation_id}`",
        "",
        "## 1. Campaign & Cryptographic Guard Summary",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Correlation ID** | `{correlation_id}` |",
        f"| **Timestamp (UTC)** | `{created_at_utc}` |",
        f"| **Operator** | `{operator_id}` |",
        f"| **Authorized Project** | `{project_id}` |",
        f"| **Trust Zone** | `{trust_zone}` |",
        f"| **Campaign Status** | `{status}` |",
        f"| **Safety Audit Passed** | `{safety_audit_passed}` |",
        f"| **C++ Audit Chain Valid** | `{audit_chain_valid}` |",
        f"| **Guard Rejections** | `{guard_rejections_count}` |",
        f"| **Report SHA-256** | `{report_sha256}` |",
        "",
        f"## 2. Identified Findings ({len(findings)})",
        "",
    ]

    if not findings:
        lines.append("No vulnerabilities or dependency advisories were detected in the scanned scope.")
    else:
        lines.extend(
            [
                "| Finding ID | CWE | Severity | Location | Summary |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for item in findings:
            fid = str(item.get("finding_id", "-"))
            cwe = str(item.get("cwe_id", "-"))
            sev = str(item.get("severity", "-"))
            loc = f"`{item.get('file_path', '-')}:{item.get('line_start', 1)}`"
            summary = str(item.get("summary", "")).replace("|", "\\|")
            lines.append(f"| `{fid}` | `{cwe}` | `{sev}` | {loc} | {summary} |")

    lines.extend(["", f"## 3. Staged Remediation Patches ({len(staged_patches)})", ""])

    if not staged_patches:
        lines.append("No remediation patches were staged for this campaign.")
    else:
        for patch in staged_patches:
            pid = str(patch.get("proposal_id", "PATCH"))
            target = str(patch.get("target_file", "unknown"))
            rationale = str(patch.get("rationale", ""))
            diff_text = str(patch.get("unified_diff", "")).strip()
            lines.extend(
                [
                    f"### `{pid}` — `{target}`",
                    rationale,
                    "",
                    "```diff",
                    diff_text,
                    "```",
                    "",
                ]
            )

    return "\n".join(lines).rstrip() + "\n"
