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

__all__ = [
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
