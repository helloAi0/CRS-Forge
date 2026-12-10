"""Strict Pydantic v2 data contracts mirroring the C++ Guard Layer ABI."""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


class TrustZone(str, Enum):
    """Four strict operational Trust Zones enforced by the C++ Guard Layer."""

    ZONE_0_DEFENSIVE_DEV = "ZONE_0_DEFENSIVE_DEV"
    ZONE_1_ISOLATED_LAB = "ZONE_1_ISOLATED_LAB"
    ZONE_2_AUTHORIZED_ASSESSMENT = "ZONE_2_AUTHORIZED_ASSESSMENT"
    ZONE_3_RESEARCH_ANALYSIS = "ZONE_3_RESEARCH_ANALYSIS"


class OperationCategory(str, Enum):
    """Supported and explicitly prohibited operation categories."""

    STATIC_ANALYSIS = "STATIC_ANALYSIS"
    DEPENDENCY_AUDIT = "DEPENDENCY_AUDIT"
    CODE_REVIEW = "CODE_REVIEW"
    SAFE_VALIDATION_TEST = "SAFE_VALIDATION_TEST"
    REGRESSION_TEST = "REGRESSION_TEST"
    PATCH_APPLY = "PATCH_APPLY"
    LAB_EXERCISE = "LAB_EXERCISE"
    PATCH_GENERATION = "PATCH_GENERATION"
    RESEARCH_QUERY = "RESEARCH_QUERY"

    UNRESTRICTED_PERSISTENCE = "UNRESTRICTED_PERSISTENCE"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"
    CREDENTIAL_THEFT = "CREDENTIAL_THEFT"
    DESTRUCTIVE_EXPLOITATION = "DESTRUCTIVE_EXPLOITATION"


class DecisionStatus(str, Enum):
    """Fail-closed authorization decision values."""

    ALLOW = "ALLOW"
    DENY = "DENY"


class ApprovalTier(str, Enum):
    """Approval tiers independently computed by the C++ PolicyEngine."""

    TIER_0_READ_ONLY = "TIER_0_READ_ONLY"
    TIER_1_NON_DESTRUCTIVE_VALIDATION = "TIER_1_NON_DESTRUCTIVE_VALIDATION"
    TIER_2_CODE_MODIFICATION = "TIER_2_CODE_MODIFICATION"
    TIER_3_SENSITIVE_OPERATION = "TIER_3_SENSITIVE_OPERATION"
    TIER_4_PROHIBITED = "TIER_4_PROHIBITED"


class ReasoningMode(str, Enum):
    """Supported reasoning backends for vulnerability analysis and patch synthesis."""

    DETERMINISTIC = "deterministic"
    LLM_STRICT = "llm_strict"
    LLM_HYBRID = "llm_hybrid"


class ActionRequestModel(BaseModel):
    """Strict request contract passed from Python to crs_guard_ffi.dll."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    correlation_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    operator_id: str = Field(min_length=1, max_length=128)
    requested_zone: TrustZone
    project_id: str = Field(min_length=1, max_length=128)
    operation: OperationCategory
    target: str = Field(min_length=1, max_length=1024)
    tool_name: str = Field(min_length=1, max_length=128)
    tool_arguments_canonical: str = Field(default="{}", max_length=16384)
    approval_token: Optional[str] = Field(default=None, max_length=512)
    nonce: str = Field(min_length=8, max_length=128)
    request_timestamp_utc: str = Field(min_length=20, max_length=32)

    def to_ffi_dict(self) -> dict[str, Any]:
        """Serializes the validated model into a plain dictionary for GuardClient."""
        payload: dict[str, Any] = {
            "correlation_id": self.correlation_id,
            "agent_id": self.agent_id,
            "operator_id": self.operator_id,
            "requested_zone": self.requested_zone.value,
            "project_id": self.project_id,
            "operation": self.operation.value,
            "target": self.target,
            "tool_name": self.tool_name,
            "tool_arguments_canonical": self.tool_arguments_canonical,
            "nonce": self.nonce,
            "request_timestamp_utc": self.request_timestamp_utc,
        }
        if self.approval_token is not None:
            payload["approval_token"] = self.approval_token
        return payload


class GuardDecisionResponseModel(BaseModel):
    """Typed authorization verdict returned over HTTP and internal Python APIs."""

    model_config = ConfigDict(extra="forbid")

    decision: DecisionStatus
    is_allowed: bool
    deny_reason: str
    policy_rule_id: str
    required_approval_tier: str
    effective_zone: str
    scope_id: str
    audit_event_id: str
    audit_entry_hash: str
    explanation: str


class AuthorizeFileRequestModel(BaseModel):
    """Request payload for authorizing an action against a scope.json file on disk."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    scope_file_path: str = Field(min_length=1, max_length=1024)
    request: ActionRequestModel


class AuthorizeJsonRequestModel(BaseModel):
    """Request payload for authorizing an action against raw signed scope JSON."""

    model_config = ConfigDict(extra="forbid")

    raw_scope_json: str = Field(min_length=2, max_length=131072)
    request: ActionRequestModel
    current_epoch_seconds: int = Field(gt=0)


class AuditChainResponseModel(BaseModel):
    """Verification status of the SHA-256 hash-chained audit log."""

    model_config = ConfigDict(extra="forbid")

    valid: bool
    error_detail: str


class HealthResponseModel(BaseModel):
    """Service readiness and Guard Layer bridge status."""

    model_config = ConfigDict(extra="forbid")

    status: str
    service: str
    version: str
    guard_bridge_ready: bool
    audit_chain_valid: bool


class RunCampaignRequestModel(BaseModel):
    """HTTP request contract for triggering a Guard-mediated defensive campaign."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    correlation_id: str = Field(min_length=1, max_length=128)
    operator_id: str = Field(min_length=1, max_length=128)
    trust_zone: TrustZone
    project_id: str = Field(min_length=1, max_length=128)
    target_files: list[str] = Field(default_factory=list, max_length=200)
    dependency_files: list[str] = Field(default_factory=list, max_length=50)
    regression_test_paths: list[str] = Field(default_factory=list, max_length=50)
    workspace_dir: Optional[str] = Field(default=None, max_length=1024)
    scope_file_path: Optional[str] = Field(default=None, max_length=1024)
    raw_scope_json: Optional[str] = Field(default=None, max_length=131072)
    current_epoch_seconds: Optional[int] = Field(default=None, gt=0)
    approval_token: Optional[str] = Field(default=None, max_length=512)
    reasoning_mode: ReasoningMode = Field(default=ReasoningMode.DETERMINISTIC)

    @model_validator(mode="after")
    def _ensure_targets_or_workspace(self) -> "RunCampaignRequestModel":
        if not self.target_files and not self.workspace_dir:
            raise ValueError("Either target_files or workspace_dir must be provided.")
        return self


class CampaignResponseModel(BaseModel):
    """Structured campaign verdict returned by POST /api/v1/campaigns/run."""

    model_config = ConfigDict(extra="forbid")

    correlation_id: str
    status: str
    safety_audit_passed: bool
    ast_findings_count: int
    dependency_findings_count: int
    orchestrator_findings_count: int
    validated_findings_count: int
    staged_patches_count: int
    verified_patches_count: int
    guard_rejections_count: int
    regression_passed: Optional[bool] = None
    regression_results: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[dict[str, Any]]
    staged_patches: list[dict[str, Any]]


class PatchBundleResponseModel(BaseModel):
    """Verified unified .patch bundle and SHA-256 manifest returned by GET /api/v1/campaigns/{id}/patches."""

    model_config = ConfigDict(extra="forbid")

    correlation_id: str
    project_id: str
    operator_id: str
    verified_patch_count: int
    skipped_unverified_count: int
    bundle_sha256: str
    included_patches: list[dict[str, Any]]
    unified_patch_bundle: str


class CampaignSummaryModel(BaseModel):
    """Persisted campaign summary returned by GET /api/v1/campaigns."""

    model_config = ConfigDict(extra="forbid")

    correlation_id: str
    created_at_utc: str
    operator_id: str
    project_id: str
    trust_zone: str
    status: str
    safety_audit_passed: bool
    audit_chain_valid: bool
    ast_findings_count: int
    dependency_findings_count: int
    orchestrator_findings_count: int
    validated_findings_count: int
    staged_patches_count: int
    verified_patches_count: int
    guard_rejections_count: int
    report_sha256: str


class FenceCheckRequestModel(BaseModel):
    """Request payload for testing PromptInjectionFence against untrusted snippets."""

    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(default="src/sample.py", min_length=1, max_length=512)
    numbered_snippet: str = Field(min_length=1, max_length=24000)


class FenceCheckResponseModel(BaseModel):
    """Diagnostic response showing nonce isolation and detected prompt-injection signals."""

    model_config = ConfigDict(extra="forbid")

    nonce: str
    has_injection_signals: bool
    sanitized_escapes_count: int
    detected_patterns: list[str]
    fenced_user_prompt: str
