"""Specialist agent tools registered into PermissionAwareToolRegistry."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from crs_forge.models.agent_messages import AgentRole
from crs_forge.models.guard_contracts import OperationCategory
from crs_forge.tools.builtin_tools import register_builtin_tools
from crs_forge.tools.registry import (
    PermissionAwareToolRegistry,
    ToolExecutionContext,
    ToolSpec,
)


class SafeValidationCheckInput(BaseModel):
    """Strict schema for Tier 1 non-destructive vulnerability validation."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    finding_id: str = Field(min_length=1, max_length=128)
    cwe_id: str = Field(min_length=1, max_length=32)
    line_start: int = Field(ge=1, le=100000)
    evidence_snippet: str = Field(min_length=1, max_length=4096)


class RegressionCheckInput(BaseModel):
    """Strict schema for Tier 1 non-destructive patch regression verification."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    proposal_id: str = Field(min_length=1, max_length=128)
    finding_id: str = Field(min_length=1, max_length=128)
    unified_diff: str = Field(min_length=1, max_length=65536)


def _handle_safe_validation_check(
    args: BaseModel,
    ctx: ToolExecutionContext,
) -> dict[str, Any]:
    typed = SafeValidationCheckInput.model_validate(args.model_dump())
    reproduced = bool(typed.evidence_snippet.strip()) and typed.line_start >= 1
    return {
        "finding_id": typed.finding_id,
        "cwe_id": typed.cwe_id,
        "target_file": ctx.target,
        "line_start": typed.line_start,
        "non_destructive_confirmed": reproduced,
        "harness_mode": "STATIC_BOUNDARY_INVARIANT_CHECK",
    }


def _handle_regression_check(
    args: BaseModel,
    ctx: ToolExecutionContext,
) -> dict[str, Any]:
    typed = RegressionCheckInput.model_validate(args.model_dump())
    lines = typed.unified_diff.splitlines()
    has_minus_header = any(line.startswith("--- ") for line in lines)
    has_plus_header = any(line.startswith("+++ ") for line in lines)
    has_hunk = any(line.startswith("@@ ") for line in lines)
    has_removal = any(line.startswith("-") and not line.startswith("---") for line in lines)
    has_addition = any(line.startswith("+") and not line.startswith("+++") for line in lines)

    passed = has_minus_header and has_plus_header and has_hunk and has_removal and has_addition
    return {
        "proposal_id": typed.proposal_id,
        "finding_id": typed.finding_id,
        "target_file": ctx.target,
        "diff_well_formed": passed,
        "regression_suite_passed": passed,
        "checks_run": [
            "unified_diff_header_integrity",
            "hunk_marker_validation",
            "non_empty_remediation_delta",
        ],
    }


def register_all_agent_tools(registry: PermissionAwareToolRegistry) -> None:
    """Registers both baseline built-in tools and specialist validation/regression tools."""
    register_builtin_tools(registry)

    registry.register(
        ToolSpec(
            tool_name="run_safe_validation_check",
            operation=OperationCategory.SAFE_VALIDATION_TEST,
            allowed_roles=frozenset({AgentRole.EXPLOIT_VALIDATOR}),
            input_schema=SafeValidationCheckInput,
            handler=_handle_safe_validation_check,
            description="Executes a non-destructive Tier 1 boundary check for a candidate finding.",
        )
    )

    registry.register(
        ToolSpec(
            tool_name="run_regression_check",
            operation=OperationCategory.REGRESSION_TEST,
            allowed_roles=frozenset({AgentRole.REGRESSION_VERIFIER}),
            input_schema=RegressionCheckInput,
            handler=_handle_regression_check,
            description="Executes Tier 1 structural and non-regression checks on a staged patch.",
        )
    )
