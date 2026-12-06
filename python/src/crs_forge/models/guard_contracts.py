"""Strict Pydantic v2 data contracts mirroring the C++ Guard Layer ABI."""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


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
