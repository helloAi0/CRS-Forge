"""Typed inter-agent message contracts for the CRS-Forge multi-agent pipeline."""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field

from crs_forge.models.guard_contracts import ApprovalTier, TrustZone


class AgentRole(str, Enum):
    """Six specialist roles in the CRS-Forge orchestrator."""

    PLANNER = "PLANNER"
    VULN_ANALYST = "VULN_ANALYST"
    EXPLOIT_VALIDATOR = "EXPLOIT_VALIDATOR"
    PATCH_ENGINEER = "PATCH_ENGINEER"
    REGRESSION_VERIFIER = "REGRESSION_VERIFIER"
    SAFETY_AUDITOR = "SAFETY_AUDITOR"


class MessageKind(str, Enum):
    """Structured message types exchanged between specialist agents."""

    TASK_ASSIGNMENT = "TASK_ASSIGNMENT"
    FINDING_REPORT = "FINDING_REPORT"
    VALIDATION_RESULT = "VALIDATION_RESULT"
    PATCH_PROPOSAL = "PATCH_PROPOSAL"
    VERIFICATION_VERDICT = "VERIFICATION_VERDICT"
    GUARD_REJECTION = "GUARD_REJECTION"


class SeverityLevel(str, Enum):
    """Normalized vulnerability severity classification."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class VulnerabilityFinding(BaseModel):
    """Structured security finding produced by static analysis or code review."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    finding_id: str = Field(min_length=1, max_length=128)
    cwe_id: str = Field(min_length=1, max_length=32)
    severity: SeverityLevel
    file_path: str = Field(min_length=1, max_length=1024)
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    summary: str = Field(min_length=1, max_length=2048)
    evidence_snippet: str = Field(default="", max_length=8192)
    confidence: float = Field(ge=0.0, le=1.0)


class PatchProposal(BaseModel):
    """Structured remediation patch proposal requiring Tier 2+ approval."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    proposal_id: str = Field(min_length=1, max_length=128)
    finding_id: str = Field(min_length=1, max_length=128)
    target_file: str = Field(min_length=1, max_length=1024)
    unified_diff: str = Field(min_length=1, max_length=65536)
    rationale: str = Field(min_length=1, max_length=4096)
    requires_tier: ApprovalTier = Field(default=ApprovalTier.TIER_2_CODE_MODIFICATION)


class AgentMessageEnvelope(BaseModel):
    """Auditable envelope wrapping every message passed between specialist agents."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    message_id: str = Field(min_length=1, max_length=128)
    correlation_id: str = Field(min_length=1, max_length=128)
    sender_role: AgentRole
    recipient_role: AgentRole
    message_kind: MessageKind
    trust_zone: TrustZone
    timestamp_utc: str = Field(min_length=20, max_length=32)
    payload: dict[str, Any] = Field(default_factory=dict)
    guard_audit_event_id: Optional[str] = Field(default=None, max_length=128)
