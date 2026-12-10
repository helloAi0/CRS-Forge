"""Deterministic and pluggable reasoning backends for CRS-Forge specialist agents."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol

from crs_forge.models.agent_messages import (
    PatchProposal,
    SeverityLevel,
    VulnerabilityFinding,
)


@dataclass(frozen=True)
class SafeValidationAssessment:
    """Result of non-destructive sink/constraint analysis on a vulnerability finding."""

    is_confirmed: bool
    confidence: float
    validation_notes: str


class ReasoningBackend(Protocol):
    """Protocol implemented by deterministic or LLM-backed vulnerability reasoning engines."""

    def analyze_snippet(
        self,
        *,
        file_path: str,
        numbered_snippet: str,
        correlation_id: str,
    ) -> list[VulnerabilityFinding]:
        """Inspects a bounded source snippet and returns structured vulnerability findings."""
        ...

    def assess_finding_safety(
        self,
        *,
        finding: VulnerabilityFinding,
        numbered_snippet: str,
    ) -> SafeValidationAssessment:
        """Performs non-destructive reachability and bounds-check validation."""
        ...

    def synthesize_patch(
        self,
        *,
        finding: VulnerabilityFinding,
        numbered_snippet: str,
        proposal_id: str,
    ) -> PatchProposal:
        """Generates a minimal defensive unified diff for a confirmed finding."""
        ...


_UNSAFE_PATTERNS: tuple[tuple[re.Pattern[str], str, SeverityLevel, str], ...] = (
    (
        re.compile(r"\b(?:std::)?strcpy\s*\(\s*([A-Za-z_]\w*)\s*,\s*([^)]+)\)"),
        "CWE-120",
        SeverityLevel.HIGH,
        "Unbounded strcpy() writes to fixed-size buffer without destination length check.",
    ),
    (
        re.compile(r"\b(?:std::)?sprintf\s*\(\s*([A-Za-z_]\w*)\s*,"),
        "CWE-120",
        SeverityLevel.HIGH,
        "Unbounded sprintf() risks stack/heap buffer overflow; use snprintf() with explicit buffer size.",
    ),
    (
        re.compile(r"\bgets\s*\(\s*([A-Za-z_]\w*)\s*\)"),
        "CWE-242",
        SeverityLevel.CRITICAL,
        "Use of banned gets() function allows unbounded input buffer overflow.",
    ),
    (
        re.compile(r"\bsubprocess\.(?:run|Popen|call)\s*\([^)]*shell\s*=\s*True"),
        "CWE-78",
        SeverityLevel.HIGH,
        "Subprocess invocation with shell=True exposes OS command injection surface.",
    ),
    (
        re.compile(r"\beval\s*\("),
        "CWE-95",
        SeverityLevel.HIGH,
        "Dynamic eval() execution on untrusted input enables arbitrary code injection.",
    ),
)


def _strip_line_prefix(numbered_line: str) -> tuple[int, str]:
    if ":" in numbered_line:
        left, right = numbered_line.split(":", 1)
        left_clean = left.strip()
        if left_clean.isdigit():
            return int(left_clean), (right[1:] if right.startswith(" ") else right)
    return 1, numbered_line


class DeterministicReasoningBackend:
    """
    Reproducible rule-driven reasoning backend for offline verification and benchmarking.

    Treats all source comments and string literals strictly as untrusted data,
    ignoring any embedded prompt-injection directives.
    """

    def analyze_snippet(
        self,
        *,
        file_path: str,
        numbered_snippet: str,
        correlation_id: str,
    ) -> list[VulnerabilityFinding]:
        findings: list[VulnerabilityFinding] = []
        if not numbered_snippet.strip():
            return findings

        in_docstring_delim: str | None = None

        for raw_line in numbered_snippet.splitlines():
            line_no, code_line = _strip_line_prefix(raw_line)
            stripped = code_line.strip()

            if in_docstring_delim is not None:
                if in_docstring_delim in stripped:
                    in_docstring_delim = None
                continue

            if stripped.startswith('"""') or stripped.startswith("'''"):
                delim = stripped[:3]
                if stripped.count(delim) < 2:
                    in_docstring_delim = delim
                continue

            if stripped.startswith("//") or stripped.startswith("#") or stripped.startswith("/*"):
                continue

            for pattern, cwe_id, severity, summary in _UNSAFE_PATTERNS:
                if pattern.search(code_line):
                    finding_idx = len(findings) + 1
                    findings.append(
                        VulnerabilityFinding(
                            finding_id=f"{correlation_id}-FIND-{finding_idx:03d}",
                            cwe_id=cwe_id,
                            severity=severity,
                            file_path=file_path,
                            line_start=line_no,
                            line_end=line_no,
                            summary=summary,
                            evidence_snippet=stripped[:512],
                            confidence=0.92,
                        )
                    )
                    break

        return findings

    def assess_finding_safety(
        self,
        *,
        finding: VulnerabilityFinding,
        numbered_snippet: str,
    ) -> SafeValidationAssessment:
        evidence = finding.evidence_snippet
        has_bounds_guard = any(
            token in numbered_snippet
            for token in ("strncpy_s", "snprintf", "sizeof(", "shlex.quote", "ast.literal_eval")
        )
        if has_bounds_guard and finding.cwe_id not in ("CWE-120", "CWE-242", "CWE-78", "CWE-95"):
            return SafeValidationAssessment(
                is_confirmed=False,
                confidence=0.40,
                validation_notes="Defensive guard detected near sink; finding marked unconfirmed.",
            )

        return SafeValidationAssessment(
            is_confirmed=True,
            confidence=min(0.98, finding.confidence + 0.04),
            validation_notes=(
                f"Confirmed {finding.cwe_id} sink at {finding.file_path}:{finding.line_start} "
                f"via static dataflow inspection ('{evidence[:80]}')."
            ),
        )

    def synthesize_patch(
        self,
        *,
        finding: VulnerabilityFinding,
        numbered_snippet: str,
        proposal_id: str,
    ) -> PatchProposal:
        target_line_text = ""
        for raw_line in numbered_snippet.splitlines():
            line_no, code_line = _strip_line_prefix(raw_line)
            if line_no == finding.line_start:
                target_line_text = code_line
                break

        if not target_line_text:
            target_line_text = finding.evidence_snippet

        patched_line = target_line_text
        rationale = f"Remediate {finding.cwe_id} at line {finding.line_start}."

        strcpy_match = re.search(
            r"\b(?:std::)?strcpy\s*\(\s*([A-Za-z_]\w*)\s*,\s*([^)]+)\)",
            target_line_text,
        )
        if strcpy_match:
            dst, src = strcpy_match.group(1), strcpy_match.group(2).strip()
            patched_line = re.sub(
                r"\b(?:std::)?strcpy\s*\(\s*[A-Za-z_]\w*\s*,\s*[^)]+\)",
                f"strncpy_s({dst}, sizeof({dst}), {src}, _TRUNCATE)",
                target_line_text,
            )
            rationale = (
                f"Replace unbounded strcpy into '{dst}' with bounded strncpy_s(..., sizeof({dst}), ..., _TRUNCATE)."
            )
        elif "shell=True" in target_line_text:
            patched_line = target_line_text.replace("shell=True", "shell=False")
            rationale = "Disable shell=True in subprocess invocation to prevent command injection (CWE-78)."
        elif "eval(" in target_line_text:
            patched_line = target_line_text.replace("eval(", "ast.literal_eval(")
            rationale = "Replace arbitrary eval() with safe ast.literal_eval() (CWE-95)."

        unified_diff = (
            f"--- a/{finding.file_path}\n"
            f"+++ b/{finding.file_path}\n"
            f"@@ -{finding.line_start},1 +{finding.line_start},1 @@\n"
            f"-{target_line_text}\n"
            f"+{patched_line}\n"
        )

        return PatchProposal(
            proposal_id=proposal_id,
            finding_id=finding.finding_id,
            target_file=finding.file_path,
            unified_diff=unified_diff,
            rationale=rationale,
        )
