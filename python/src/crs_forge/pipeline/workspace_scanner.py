"""Exclusion-aware recursive repository discovery for CRS-Forge campaigns."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "build",
        "dist",
        "out",
        "target",
        ".idea",
        ".vs",
    }
)

SUPPORTED_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".c",
        ".cc",
        ".cpp",
        ".cxx",
        ".h",
        ".hpp",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".go",
        ".java",
    }
)

SUPPORTED_DEPENDENCY_FILENAMES: frozenset[str] = frozenset(
    {
        "requirements.txt",
        "pyproject.toml",
        "package.json",
    }
)


@dataclass(frozen=True)
class WorkspaceDiscoveryResult:
    """Categorized repository files discovered within an authorized workspace."""

    workspace_root: str
    source_files: list[str] = field(default_factory=list)
    dependency_files: list[str] = field(default_factory=list)
    skipped_excluded_count: int = 0
    skipped_oversized_count: int = 0


def _is_excluded(candidate_posix: str, excluded_prefixes: Sequence[str]) -> bool:
    cand_lower = candidate_posix.lower().rstrip("/")
    for raw_ex in excluded_prefixes:
        ex_norm = Path(raw_ex).as_posix().lower().rstrip("/")
        if not ex_norm:
            continue
        if cand_lower == ex_norm or cand_lower.startswith(ex_norm + "/"):
            return True
    return False


def discover_workspace_targets(
    workspace_dir: str | Path,
    *,
    excluded_targets: Sequence[str] = (),
    ignored_dir_names: Iterable[str] = DEFAULT_IGNORED_DIRS,
    max_source_files: int = 50,
    max_dependency_files: int = 20,
    max_file_bytes: int = 524_288,
) -> WorkspaceDiscoveryResult:
    """
    Deterministically walks workspace_dir to collect source files and dependency manifests
    while respecting ignored directories, file size caps, and scope excluded_targets.
    """
    root = Path(workspace_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Workspace directory not found: {workspace_dir}")

    ignored_lower = {name.lower() for name in ignored_dir_names}
    source_files: list[str] = []
    dependency_files: list[str] = []
    skipped_excluded = 0
    skipped_oversized = 0

    for current_root, dirnames, filenames in os.walk(root):
        current_path = Path(current_root)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d.lower() in ignored_lower:
                continue
            sub_posix = (current_path / d).as_posix()
            if _is_excluded(sub_posix, excluded_targets):
                skipped_excluded += 1
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = current_path / fname
            f_posix = fpath.as_posix()
            if _is_excluded(f_posix, excluded_targets):
                skipped_excluded += 1
                continue

            try:
                size = fpath.stat().st_size
            except OSError:
                continue
            if size > max_file_bytes:
                skipped_oversized += 1
                continue

            lower_name = fname.lower()
            suffix = fpath.suffix.lower()

            if lower_name in SUPPORTED_DEPENDENCY_FILENAMES:
                if len(dependency_files) < max_dependency_files:
                    dependency_files.append(f_posix)
            elif suffix in SUPPORTED_SOURCE_EXTENSIONS:
                if len(source_files) < max_source_files:
                    source_files.append(f_posix)

    return WorkspaceDiscoveryResult(
        workspace_root=root.as_posix(),
        source_files=source_files,
        dependency_files=dependency_files,
        skipped_excluded_count=skipped_excluded,
        skipped_oversized_count=skipped_oversized,
    )
