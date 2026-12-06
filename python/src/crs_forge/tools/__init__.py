"""Permission-Aware Tool Registry for CRS-Forge specialist agents."""

from crs_forge.tools.builtin_tools import (
    ReadSourceSnippetInput,
    StageUnifiedPatchInput,
    register_builtin_tools,
)
from crs_forge.tools.registry import (
    PermissionAwareToolRegistry,
    ScopeBinding,
    ToolExecutionContext,
    ToolInvocationResult,
    ToolSpec,
)

__all__ = [
    "PermissionAwareToolRegistry",
    "ReadSourceSnippetInput",
    "ScopeBinding",
    "StageUnifiedPatchInput",
    "ToolExecutionContext",
    "ToolInvocationResult",
    "ToolSpec",
    "register_builtin_tools",
]
