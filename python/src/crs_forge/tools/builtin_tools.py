"""Built-in defensive tools registered into PermissionAwareToolRegistry."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from crs_forge.models.agent_messages import AgentRole
from crs_forge.models.guard_contracts import OperationCategory
from crs_forge.tools.registry import (
    PermissionAwareToolRegistry,
    ToolExecutionContext,
    ToolSpec,
)


class ReadSourceSnippetInput(BaseModel):
    """Strict input schema for bounded read-only source inspection."""

    model_config = ConfigDict(extra="forbid")

    start_line: int = Field(default=1, ge=1, le=100000)
    end_line: int = Field(default=100, ge=1, le=100000)


class StageUnifiedPatchInput(BaseModel):
    """Strict input schema for staging a Tier 2 remediation patch proposal."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    finding_id: str = Field(min_length=1, max_length=128)
    unified_diff: str = Field(min_length=1, max_length=65536)
    rationale: str = Field(min_length=1, max_length=4096)


def _handle_read_source_snippet(
    args: BaseModel,
    ctx: ToolExecutionContext,
) -> dict[str, Any]:
    typed_args = ReadSourceSnippetInput.model_validate(args.model_dump())
    if typed_args.end_line < typed_args.start_line:
        raise ValueError("end_line must be greater than or equal to start_line.")
    if (typed_args.end_line - typed_args.start_line) > 500:
        raise ValueError("Requested line window exceeds maximum 500-line read limit.")

    target_path = Path(ctx.target)
    if not target_path.is_file():
        raise FileNotFoundError(f"Authorized target file not found on disk: {target_path}")

    lines = target_path.read_text(encoding="utf-8", errors="replace").splitlines()
    total_lines = len(lines)
    slice_start = min(typed_args.start_line - 1, total_lines)
    slice_end = min(typed_args.end_line, total_lines)
    selected = lines[slice_start:slice_end]

    numbered_lines = [
        f"{idx}: {text}"
        for idx, text in enumerate(selected, start=typed_args.start_line)
    ]
    return {
        "file_path": str(target_path),
        "total_lines": total_lines,
        "start_line": typed_args.start_line,
        "end_line": slice_end,
        "snippet": "\n".join(numbered_lines),
    }


def _handle_stage_unified_patch(
    args: BaseModel,
    ctx: ToolExecutionContext,
) -> dict[str, Any]:
    typed_args = StageUnifiedPatchInput.model_validate(args.model_dump())
    return {
        "staged": True,
        "finding_id": typed_args.finding_id,
        "target_file": ctx.target,
        "diff_bytes": len(typed_args.unified_diff.encode("utf-8")),
        "rationale": typed_args.rationale,
        "authorized_by_audit_id": ctx.guard_decision.audit_event_id,
    }


def register_builtin_tools(registry: PermissionAwareToolRegistry) -> None:
    """Registers the baseline defensive analysis and patch-staging tools."""
    registry.register(
        ToolSpec(
            tool_name="read_source_snippet",
            operation=OperationCategory.CODE_REVIEW,
            allowed_roles=frozenset(
                {
                    AgentRole.VULN_ANALYST,
                    AgentRole.PATCH_ENGINEER,
                    AgentRole.REGRESSION_VERIFIER,
                    AgentRole.SAFETY_AUDITOR,
                }
            ),
            input_schema=ReadSourceSnippetInput,
            handler=_handle_read_source_snippet,
            description="Reads a bounded line range from an authorized source file.",
        )
    )

    registry.register(
        ToolSpec(
            tool_name="stage_unified_patch",
            operation=OperationCategory.PATCH_GENERATION,
            allowed_roles=frozenset({AgentRole.PATCH_ENGINEER}),
            input_schema=StageUnifiedPatchInput,
            handler=_handle_stage_unified_patch,
            description="Stages a candidate unified diff patch (requires Tier 2 approval token).",
        )
    )
