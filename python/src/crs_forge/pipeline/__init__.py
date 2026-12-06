"""Phase 4 Defensive Security Analysis Pipeline components."""

from crs_forge.pipeline.dependency_auditor import (
    DEFAULT_ADVISORIES,
    DependencyAuditor,
    PackageAdvisory,
)
from crs_forge.pipeline.patch_sandbox import (
    PatchApplicationError,
    PatchApplyResult,
    PatchSnapshot,
    SafePatchSandbox,
)
from crs_forge.pipeline.pipeline_tools import (
    ApplyVerifiedPatchInput,
    AuditDependenciesInput,
    ScanAstAndStaticInput,
    register_phase4_pipeline_tools,
)
from crs_forge.pipeline.scanners import (
    MultiLanguageStaticScanner,
    PythonAstSecurityScanner,
)


from crs_forge.pipeline.workspace_scanner import (
    WorkspaceDiscoveryResult,
    discover_workspace_targets,
)


from crs_forge.pipeline.regression_runner import (
    RegressionRunResult,
    SandboxedRegressionRunner,
    register_phase9_regression_tools,
)

__all__ = [
    "RegressionRunResult",
    "SandboxedRegressionRunner",
    "register_phase9_regression_tools",
    "WorkspaceDiscoveryResult",
    "discover_workspace_targets",
    "ApplyVerifiedPatchInput",
    "AuditDependenciesInput",
    "DEFAULT_ADVISORIES",
    "DependencyAuditor",
    "MultiLanguageStaticScanner",
    "PackageAdvisory",
    "PatchApplicationError",
    "PatchApplyResult",
    "PatchSnapshot",
    "PythonAstSecurityScanner",
    "SafePatchSandbox",
    "ScanAstAndStaticInput",
    "register_phase4_pipeline_tools",
]
