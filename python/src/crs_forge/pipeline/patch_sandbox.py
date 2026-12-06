"""Atomic unified-diff patch application and SHA-256 verified rollback sandbox."""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass(frozen=True)
class PatchSnapshot:
    """Pre-patch backup snapshot enabling deterministic SHA-256 verified rollback."""

    snapshot_id: str
    target_file: str
    pre_patch_sha256: str
    post_patch_sha256: str
    original_bytes: bytes


@dataclass(frozen=True)
class PatchApplyResult:
    """Outcome of applying a unified diff inside SafePatchSandbox."""

    applied: bool
    snapshot_id: str
    target_file: str
    pre_patch_sha256: str
    post_patch_sha256: str
    hunks_applied: int


class PatchApplicationError(RuntimeError):
    """Raised fail-closed when a unified diff fails containment or context checks."""


class SafePatchSandbox:
    """
    Applies unified diffs to authorized files inside a bounded workspace root.

    Guarantees:
      1. Path traversal outside workspace_root is blocked fail-closed.
      2. Every hunk's removed/context lines must match disk contents before writing.
      3. Pre-patch bytes and SHA-256 digests are snapshotted for deterministic rollback.
    """

    def __init__(self, workspace_root: str | Path) -> None:
        self._workspace_root = Path(workspace_root).resolve()
        self._snapshots: dict[str, PatchSnapshot] = {}

    @property
    def workspace_root(self) -> Path:
        return self._workspace_root

    def _resolve_contained_file(self, target_file: str | Path) -> Path:
        candidate = Path(target_file)
        resolved = (
            candidate.resolve()
            if candidate.is_absolute()
            else (self._workspace_root / candidate).resolve()
        )
        if not resolved.is_relative_to(self._workspace_root):
            raise PatchApplicationError(
                f"Path traversal blocked: '{resolved}' escapes workspace '{self._workspace_root}'."
            )
        if not resolved.is_file():
            raise PatchApplicationError(f"Target file does not exist: '{resolved}'.")
        return resolved

    def apply_unified_diff(
        self,
        *,
        target_file: str | Path,
        unified_diff: str,
    ) -> PatchApplyResult:
        resolved = self._resolve_contained_file(target_file)
        original_bytes = resolved.read_bytes()
        pre_sha256 = hashlib.sha256(original_bytes).hexdigest()

        original_text = original_bytes.decode("utf-8")
        had_trailing_newline = original_text.endswith("\n")
        file_lines = original_text.splitlines()

        diff_lines = unified_diff.splitlines()
        hunks: list[tuple[int, list[str]]] = []
        idx = 0
        while idx < len(diff_lines):
            line = diff_lines[idx]
            if line.startswith("--- ") or line.startswith("+++ "):
                idx += 1
                continue
            header_match = _HUNK_HEADER_RE.match(line)
            if header_match:
                old_start = int(header_match.group(1))
                idx += 1
                body: list[str] = []
                while idx < len(diff_lines) and not _HUNK_HEADER_RE.match(diff_lines[idx]):
                    if diff_lines[idx].startswith(("--- ", "+++ ")):
                        break
                    body.append(diff_lines[idx])
                    idx += 1
                hunks.append((old_start, body))
            else:
                idx += 1

        if not hunks:
            raise PatchApplicationError("Unified diff contained zero valid @@ hunks.")

        updated_lines = list(file_lines)
        line_offset = 0

        for old_start, body in hunks:
            cursor = max(0, old_start - 1 + line_offset)
            expected_old: list[str] = []
            replacement_new: list[str] = []

            for raw_op in body:
                if raw_op.startswith("\\ No newline"):
                    continue
                if raw_op.startswith("-"):
                    expected_old.append(raw_op[1:])
                elif raw_op.startswith("+"):
                    replacement_new.append(raw_op[1:])
                elif raw_op.startswith(" "):
                    expected_old.append(raw_op[1:])
                    replacement_new.append(raw_op[1:])
                else:
                    raise PatchApplicationError(f"Malformed diff hunk line: '{raw_op}'")

            actual_slice = updated_lines[cursor : cursor + len(expected_old)]
            if actual_slice != expected_old:
                raise PatchApplicationError(
                    f"Hunk context mismatch at line {old_start}: expected {expected_old!r}, found {actual_slice!r}."
                )

            updated_lines[cursor : cursor + len(expected_old)] = replacement_new
            line_offset += len(replacement_new) - len(expected_old)

        new_text = "\n".join(updated_lines)
        if had_trailing_newline or new_text:
            new_text += "\n"

        new_bytes = new_text.encode("utf-8")
        post_sha256 = hashlib.sha256(new_bytes).hexdigest()

        temp_path = resolved.with_name(f".{resolved.name}.crs_tmp_{uuid.uuid4().hex[:8]}")
        temp_path.write_bytes(new_bytes)
        temp_path.replace(resolved)

        snapshot_id = f"snap-{uuid.uuid4().hex[:12]}"
        self._snapshots[snapshot_id] = PatchSnapshot(
            snapshot_id=snapshot_id,
            target_file=resolved.as_posix(),
            pre_patch_sha256=pre_sha256,
            post_patch_sha256=post_sha256,
            original_bytes=original_bytes,
        )

        return PatchApplyResult(
            applied=True,
            snapshot_id=snapshot_id,
            target_file=resolved.as_posix(),
            pre_patch_sha256=pre_sha256,
            post_patch_sha256=post_sha256,
            hunks_applied=len(hunks),
        )

    def rollback(self, snapshot_id: str) -> str:
        """Restores original file bytes from snapshot and verifies SHA-256 integrity."""
        snapshot = self._snapshots.get(snapshot_id)
        if snapshot is None:
            raise PatchApplicationError(f"Unknown snapshot_id: '{snapshot_id}'.")

        target = Path(snapshot.target_file)
        temp_path = target.with_name(f".{target.name}.crs_rb_{uuid.uuid4().hex[:8]}")
        temp_path.write_bytes(snapshot.original_bytes)
        temp_path.replace(target)

        restored_sha256 = hashlib.sha256(target.read_bytes()).hexdigest()
        if restored_sha256 != snapshot.pre_patch_sha256:
            raise PatchApplicationError("Rollback SHA-256 verification failed.")
        return restored_sha256
