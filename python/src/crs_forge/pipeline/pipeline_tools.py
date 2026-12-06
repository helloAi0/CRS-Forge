"""Guard-mediated Phase 4 defensive pipeline tools registered into PermissionAwareToolRegistry."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from crs_forge.agents.agent_tools import register_all_agent_tools
from crs_forge.models.agent_messages import AgentRole
from crs_forge.models.guard_contracts import OperationCategory
from crs_forge.pipeline.dependency_auditor import DependencyAuditor
from crs_forge.pipeline.patch_sandbox import SafePatchSandbox
from crs_forge.pipeline.scanners import MultiLanguageStaticScanner
from crs_forge.tools.registry import (
    PermissionAwareToolRegistry,
    ToolExecutionContext,
    ToolSpec,
)


class ScanAstAndStaticInput(BaseModel):
    """Strict input schema for Tier 0 AST & multi-language static scanning."""

    model_config = ConfigDict(extra="forbid")

    include_snippets: bool = Field(default=True)


class AuditDependenciesInput(BaseModel):
    """Strict input schema for Tier 0 dependency vulnerability auditing."""

    model_config = ConfigDict(extra="forbid")

    manifest_format: str = Field(default="requirements.txt", pattern=r"^requirements\.txt$")


class ApplyVerifiedPatchInput(BaseModel):
    """Strict input schema for Tier 2 atomic patch application inside SafePatchSandbox."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    proposal_id: str = Field(min_length=1, max_length=128)
    workspace_root: str = Field(min_length=1, max_length=1024)
    unified_diff: str = Field(min_length=1, max_length=65536)


def register_phase4_pipeline_tools(
    registry: PermissionAwareToolRegistry,
    sandbox_registry: dict[str, SafePatchSandbox] | None = None,
) -> dict[str, SafePatchSandbox]:
    """Registers all Phase 3 agent tools plus Phase 4 static/dependency/sandbox tools."""
    register_all_agent_tools(registry)

    scanner = MultiLanguageStaticScanner()
    auditor = DependencyAuditor()
    sandboxes = sandbox_registry if sandbox_registry is not None else {}

    def _handle_scan_ast_and_static(args: BaseModel, ctx: ToolExecutionContext) -> dict[str, Any]:
        typed = ScanAstAndStaticInput.model_validate(args.model_dump())
        findings = scanner.scan_file(
            target_path=ctx.target,
            correlation_id=ctx.correlation_id,
        )
        serialized = []
        for f in findings:
            item = f.model_dump(mode="json")
            if not typed.include_snippets:
                item["evidence_snippet"] = ""
            serialized.append(item)
        return {
            "target_file": ctx.target,
            "findings_count": len(serialized),
            "findings": serialized,
        }

    def _handle_audit_dependencies(args: BaseModel, ctx: ToolExecutionContext) -> dict[str, Any]:
        AuditDependenciesInput.model_validate(args.model_dump())
        findings = auditor.audit_file(
            manifest_path=ctx.target,
            correlation_id=ctx.correlation_id,
        )
        return {
            "manifest_file": ctx.target,
            "findings_count": len(findings),
            "findings": [f.model_dump(mode="json") for f in findings],
        }

    def _handle_apply_verified_patch(args: BaseModel, ctx: ToolExecutionContext) -> dict[str, Any]:
        typed = ApplyVerifiedPatchInput.model_validate(args.model_dump())
        ws_key = Path(typed.workspace_root).resolve().as_posix()
        sandbox = sandboxes.get(ws_key)
        if sandbox is None:
            sandbox = SafePatchSandbox(ws_key)
            sandboxes[ws_key] = sandbox

        res = sandbox.apply_unified_diff(
            target_file=ctx.target,
            unified_diff=typed.unified_diff,
        )
        return {
            "applied": res.applied,
            "proposal_id": typed.proposal_id,
            "snapshot_id": res.snapshot_id,
            "target_file": res.target_file,
            "pre_patch_sha256": res.pre_patch_sha256,
            "post_patch_sha256": res.post_patch_sha256,
            "hunks_applied": res.hunks_applied,
        }

    registry.register(
        ToolSpec(
            tool_name="scan_ast_and_static",
            operation=OperationCategory.STATIC_ANALYSIS,
            allowed_roles=frozenset({AgentRole.VULN_ANALYST, AgentRole.SAFETY_AUDITOR}),
            input_schema=ScanAstAndStaticInput,
            handler=_handle_scan_ast_and_static,
            description="Runs Python AST or C/C++ static vulnerability analysis on an authorized file.",
        )
    )

    registry.register(
        ToolSpec(
            tool_name="audit_dependencies",
            operation=OperationCategory.DEPENDENCY_AUDIT,
            allowed_roles=frozenset({AgentRole.VULN_ANALYST, AgentRole.SAFETY_AUDITOR}),
            input_schema=AuditDependenciesInput,
            handler=_handle_audit_dependencies,
            description="Audits a requirements.txt manifest against known CVE/CWE package advisories.",
        )
    )

    registry.register(
        ToolSpec(
            tool_name="apply_verified_patch",
            operation=OperationCategory.PATCH_GENERATION,
            allowed_roles=frozenset({AgentRole.PATCH_ENGINEER}),
            input_schema=ApplyVerifiedPatchInput,
            handler=_handle_apply_verified_patch,
            description="Atomically applies a unified diff inside SafePatchSandbox with SHA-256 snapshot.",
        )
    )

    return sandboxes
