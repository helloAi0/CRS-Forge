"""Strict Pydantic v2 structured output validator and unsafe-diff gate for LLM responses."""

from __future__ import annotations

import json
import re
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from crs_forge.models.agent_messages import (
    PatchProposal,
    SeverityLevel,
    VulnerabilityFinding,
)

_FORBIDDEN_ADDED_LINE_SINKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("shell_true", re.compile(r"\bshell\s*=\s*True\b")),
    ("dynamic_eval", re.compile(r"\beval\s*\(")),
    ("dynamic_exec", re.compile(r"\bexec\s*\(")),
    ("unsafe_pickle", re.compile(r"\bpickle\.loads?\s*\(")),
    ("os_system", re.compile(r"\bos\.(system|popen)\s*\(")),
)


class LlmValidationError(ValueError):
    """Raised fail-closed when an LLM response violates schema, bounds, or safety constraints."""


class LlmFindingCandidate(BaseModel):
    """Strict wire schema for an individual vulnerability finding returned by an LLM."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    cwe_id: str = Field(pattern=r"^CWE-\d{1,5}$")
    severity: SeverityLevel
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    summary: str = Field(min_length=5, max_length=1024)
    confidence: float = Field(ge=0.0, le=1.0)


class LlmAnalysisEnvelope(BaseModel):
    """Strict top-level JSON schema for LLM vulnerability analysis output."""

    model_config = ConfigDict(extra="forbid")

    findings: list[LlmFindingCandidate] = Field(default_factory=list, max_length=50)


class LlmPatchCandidate(BaseModel):
    """Strict wire schema for a proposed unified diff returned by an LLM."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    unified_diff: str = Field(min_length=10, max_length=32768)
    rationale: str = Field(min_length=5, max_length=2048)
    confidence: float = Field(ge=0.0, le=1.0)


class LlmPatchEnvelope(BaseModel):
    """Strict top-level JSON schema for LLM patch synthesis output."""

    model_config = ConfigDict(extra="forbid")

    has_patch: bool
    patch: Optional[LlmPatchCandidate] = None


def _parse_numbered_lines(numbered_snippet: str) -> dict[int, str]:
    line_map: dict[int, str] = {}
    for raw_line in numbered_snippet.splitlines():
        if ":" in raw_line:
            prefix, rest = raw_line.split(":", 1)
            if prefix.strip().isdigit():
                line_map[int(prefix.strip())] = rest.strip()
    return line_map


class StructuredOutputValidator:
    """Validates and grounds raw LLM JSON responses before any agent or tool consumes them."""

    @staticmethod
    def extract_json_object(raw_text: str) -> dict[str, Any]:
        cleaned = raw_text.strip()
        if cleaned.startswith("```"):
            lines = cleaned.splitlines()
            if len(lines) >= 3 and lines[-1].strip().startswith("```"):
                cleaned = "\n".join(lines[1:-1]).strip()

        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise LlmValidationError(f"LLM output is not valid JSON: {exc}") from exc

        if not isinstance(parsed, dict):
            raise LlmValidationError("LLM JSON root must be an object.")
        return parsed

    def validate_findings(
        self,
        *,
        raw_response_text: str,
        file_path: str,
        numbered_snippet: str,
        correlation_id: str,
    ) -> list[VulnerabilityFinding]:
        payload = self.extract_json_object(raw_response_text)
        try:
            envelope = LlmAnalysisEnvelope.model_validate(payload)
        except ValidationError as exc:
            raise LlmValidationError(f"LLM findings schema validation failed: {exc}") from exc

        line_map = _parse_numbered_lines(numbered_snippet)
        max_line = max(line_map.keys()) if line_map else max(1, len(numbered_snippet.splitlines()))

        verified_findings: list[VulnerabilityFinding] = []
        for idx, cand in enumerate(envelope.findings, start=1):
            if cand.line_end < cand.line_start:
                raise LlmValidationError(
                    f"Invalid line range {cand.line_start}..{cand.line_end} in LLM finding."
                )
            if cand.line_start > max_line or cand.line_end > max_line:
                raise LlmValidationError(
                    f"Out-of-bounds line range {cand.line_start}..{cand.line_end} (max line {max_line})."
                )

            grounded_evidence = line_map.get(cand.line_start, "")[:512]
            verified_findings.append(
                VulnerabilityFinding(
                    finding_id=f"{correlation_id}-LLM-{idx:03d}",
                    cwe_id=cand.cwe_id,
                    severity=cand.severity,
                    file_path=file_path,
                    line_start=cand.line_start,
                    line_end=cand.line_end,
                    summary=cand.summary,
                    evidence_snippet=grounded_evidence,
                    confidence=cand.confidence,
                )
            )

        return verified_findings

    def validate_patch(
        self,
        *,
        raw_response_text: str,
        finding: VulnerabilityFinding,
        correlation_id: str,
    ) -> Optional[PatchProposal]:
        payload = self.extract_json_object(raw_response_text)
        try:
            envelope = LlmPatchEnvelope.model_validate(payload)
        except ValidationError as exc:
            raise LlmValidationError(f"LLM patch schema validation failed: {exc}") from exc

        if not envelope.has_patch or envelope.patch is None:
            return None

        diff = envelope.patch.unified_diff
        diff_lines = diff.splitlines()
        has_old_hdr = any(line.startswith("--- ") for line in diff_lines)
        has_new_hdr = any(line.startswith("+++ ") for line in diff_lines)
        has_hunk_hdr = any(line.startswith("@@ -") for line in diff_lines)
        if not (has_old_hdr and has_new_hdr and has_hunk_hdr):
            raise LlmValidationError("LLM patch unified_diff is missing ---, +++, or @@ headers.")

        for line in diff_lines:
            if line.startswith("+") and not line.startswith("+++ "):
                added_code = line[1:]
                for sink_name, sink_re in _FORBIDDEN_ADDED_LINE_SINKS:
                    if sink_re.search(added_code):
                        raise LlmValidationError(
                            f"LLM proposed patch blocked: added line introduces forbidden sink '{sink_name}'."
                        )

        return PatchProposal(
            proposal_id=f"{correlation_id}-LLMPATCH-{finding.finding_id}",
            finding_id=finding.finding_id,
            target_file=finding.file_path,
            unified_diff=diff if diff.endswith("\n") else diff + "\n",
            rationale=envelope.patch.rationale,
            confidence=envelope.patch.confidence,
        )
