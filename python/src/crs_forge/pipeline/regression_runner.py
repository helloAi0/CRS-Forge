"""Subprocess-isolated Pytest/CTest regression runner with atomic SHA-256 rollback."""

from __future__ import annotations

import hashlib
import inspect
import os
import re
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from crs_forge.models.guard_contracts import OperationCategory

_HUNK_HEADER_RE = re.compile(
    r"^@@ -(?P<old_start>\d+)(?:,(?P<old_count>\d+))? \+(?P<new_start>\d+)(?:,(?P<new_count>\d+))? @@"
)

_SAFE_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "PATHEXT",
    "PYTHONPATH",
    "HOME",
    "USERPROFILE",
)


@dataclass(frozen=True)
class RegressionRunResult:
    """Structured verdict from executing pytest or ctest against a staged patch."""

    runner_kind: str
    target_file: str
    test_targets: list[str]
    passed: bool
    exit_code: int
    duration_ms: float
    before_sha256: str
    patched_sha256: str
    restored_sha256: str
    rollback_verified: bool
    stdout_excerpt: str
    stderr_excerpt: str


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _apply_unified_diff_to_text(original_text: str, unified_diff: str) -> str:
    """Deterministically applies a unified diff to original_text or raises ValueError."""
    newline = "\r\n" if "\r\n" in original_text else "\n"
    orig_lines = original_text.splitlines()
    diff_lines = unified_diff.splitlines()

    hunk_indices = [i for i, line in enumerate(diff_lines) if line.startswith("@@ ")]
    if not hunk_indices:
        raise ValueError("Unified diff contains no valid @@ hunk headers.")

    out_lines: list[str] = []
    orig_cursor = 0

    for idx_pos, hunk_start_idx in enumerate(hunk_indices):
        header = diff_lines[hunk_start_idx]
        match = _HUNK_HEADER_RE.match(header)
        if not match:
            raise ValueError(f"Malformed unified diff hunk header: {header}")

        old_start = int(match.group("old_start"))
        target_zero_idx = max(0, old_start - 1)
        if target_zero_idx < orig_cursor or target_zero_idx > len(orig_lines):
            raise ValueError(
                f"Hunk line offset {old_start} out of bounds for file with {len(orig_lines)} lines."
            )

        out_lines.extend(orig_lines[orig_cursor:target_zero_idx])
        orig_cursor = target_zero_idx

        next_hunk_idx = (
            hunk_indices[idx_pos + 1] if idx_pos + 1 < len(hunk_indices) else len(diff_lines)
        )
        for body_line in diff_lines[hunk_start_idx + 1 : next_hunk_idx]:
            if not body_line:
                continue
            if body_line.startswith("\\ No newline"):
                continue
            prefix = body_line[0]
            content = body_line[1:]
            if prefix == " ":
                if orig_cursor >= len(orig_lines) or orig_lines[orig_cursor] != content:
                    raise ValueError(f"Context line mismatch at line {orig_cursor + 1}: {content!r}")
                out_lines.append(orig_lines[orig_cursor])
                orig_cursor += 1
            elif prefix == "-":
                if orig_cursor >= len(orig_lines) or orig_lines[orig_cursor] != content:
                    raise ValueError(f"Removal line mismatch at line {orig_cursor + 1}: {content!r}")
                orig_cursor += 1
            elif prefix == "+":
                out_lines.append(content)
            else:
                raise ValueError(f"Unexpected diff line prefix {prefix!r} in line: {body_line!r}")

    out_lines.extend(orig_lines[orig_cursor:])
    trailing = newline if original_text.endswith(("\n", "\r\n")) else ""
    return newline.join(out_lines) + trailing


def _build_scrubbed_env() -> dict[str, str]:
    """Builds a minimal subprocess environment excluding API keys and approval tokens."""
    env: dict[str, str] = {"PYTHONDONTWRITEBYTECODE": "1"}
    for key in _SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    return env


class SandboxedRegressionRunner:
    """
    Applies a unified diff to a target file, runs pytest or ctest with shell=False
    and a scrubbed environment, and guarantees atomic byte-exact rollback.
    """

    def __init__(self, *, timeout_seconds: float = 30.0, max_output_chars: int = 4000) -> None:
        self._timeout_seconds = timeout_seconds
        self._max_output_chars = max_output_chars

    def run_pytest_with_patch(
        self,
        *,
        target_file: str | Path,
        unified_diff: str,
        test_paths: Sequence[str | Path],
        working_dir: str | Path | None = None,
    ) -> RegressionRunResult:
        """Stages unified_diff on target_file, runs pytest on test_paths, and rolls back."""
        if not test_paths:
            raise ValueError("At least one pytest test path must be supplied.")
        resolved_tests = [Path(tp).resolve().as_posix() for tp in test_paths]
        cmd = [sys.executable, "-m", "pytest", "-q", *resolved_tests]
        cwd = Path(working_dir).resolve() if working_dir else Path(resolved_tests[0]).parent
        return self._execute_with_atomic_rollback(
            runner_kind="pytest",
            target_file=target_file,
            unified_diff=unified_diff,
            test_targets=resolved_tests,
            cmd=cmd,
            cwd=cwd,
        )

    def run_ctest_with_patch(
        self,
        *,
        target_file: str | Path,
        unified_diff: str,
        build_dir: str | Path,
        build_config: str = "Release",
        test_regex: str | None = None,
    ) -> RegressionRunResult:
        """Stages unified_diff on target_file, runs ctest in build_dir, and rolls back."""
        resolved_build = Path(build_dir).resolve()
        if not resolved_build.is_dir():
            raise FileNotFoundError(f"CTest build directory not found: {build_dir}")
        cmd = [
            "ctest",
            "--test-dir",
            resolved_build.as_posix(),
            "-C",
            build_config,
            "--output-on-failure",
        ]
        if test_regex:
            cmd.extend(["-R", test_regex])
        return self._execute_with_atomic_rollback(
            runner_kind="ctest",
            target_file=target_file,
            unified_diff=unified_diff,
            test_targets=[resolved_build.as_posix()],
            cmd=cmd,
            cwd=resolved_build,
        )

    def _execute_with_atomic_rollback(
        self,
        *,
        runner_kind: str,
        target_file: str | Path,
        unified_diff: str,
        test_targets: list[str],
        cmd: list[str],
        cwd: Path,
    ) -> RegressionRunResult:
        target_path = Path(target_file).resolve()
        if not target_path.is_file():
            raise FileNotFoundError(f"Target file not found: {target_file}")

        original_bytes = target_path.read_bytes()
        before_sha = _sha256_bytes(original_bytes)
        original_text = original_bytes.decode("utf-8")
        patched_text = _apply_unified_diff_to_text(original_text, unified_diff)
        patched_bytes = patched_text.encode("utf-8")
        patched_sha = _sha256_bytes(patched_bytes)

        start_time = time.perf_counter()
        exit_code = -1
        stdout_text = ""
        stderr_text = ""

        try:
            target_path.write_bytes(patched_bytes)
            proc = subprocess.run(
                cmd,
                cwd=cwd,
                env=_build_scrubbed_env(),
                capture_output=True,
                text=True,
                shell=False,
                timeout=self._timeout_seconds,
            )
            exit_code = int(proc.returncode)
            stdout_text = (proc.stdout or "")[-self._max_output_chars :]
            stderr_text = (proc.stderr or "")[-self._max_output_chars :]
        except subprocess.TimeoutExpired as exc:
            exit_code = 124
            stderr_text = f"Regression test timed out after {self._timeout_seconds}s: {exc}"
        finally:
            target_path.write_bytes(original_bytes)

        duration_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
        restored_sha = _sha256_bytes(target_path.read_bytes())
        rollback_ok = restored_sha == before_sha

        return RegressionRunResult(
            runner_kind=runner_kind,
            target_file=target_path.as_posix(),
            test_targets=test_targets,
            passed=(exit_code == 0 and rollback_ok),
            exit_code=exit_code,
            duration_ms=duration_ms,
            before_sha256=before_sha,
            patched_sha256=patched_sha,
            restored_sha256=restored_sha,
            rollback_verified=rollback_ok,
            stdout_excerpt=stdout_text,
            stderr_excerpt=stderr_text,
        )


def register_phase9_regression_tools(registry: Any) -> None:
    """Registers the Guard-mediated run_sandboxed_regression tool on PermissionAwareToolRegistry."""
    runner = SandboxedRegressionRunner()

    def _handle_sandboxed_regression(target: str, arguments: dict[str, Any]) -> dict[str, Any]:
        runner_kind = str(arguments.get("runner_kind", "pytest")).lower()
        unified_diff = str(arguments.get("unified_diff", ""))
        if not unified_diff.strip():
            raise ValueError("arguments.unified_diff is required for run_sandboxed_regression.")

        if runner_kind == "ctest":
            build_dir = str(arguments.get("build_dir", "cpp/build"))
            build_config = str(arguments.get("build_config", "Release"))
            test_regex = arguments.get("test_regex")
            res = runner.run_ctest_with_patch(
                target_file=target,
                unified_diff=unified_diff,
                build_dir=build_dir,
                build_config=build_config,
                test_regex=str(test_regex) if test_regex else None,
            )
        else:
            raw_tests = arguments.get("test_paths") or [target]
            test_paths = [str(p) for p in raw_tests]
            working_dir = arguments.get("working_dir")
            res = runner.run_pytest_with_patch(
                target_file=target,
                unified_diff=unified_diff,
                test_paths=test_paths,
                working_dir=str(working_dir) if working_dir else None,
            )
        return asdict(res)

    register_fn: Callable[..., Any] = getattr(registry, "register_tool", None) or getattr(
        registry, "register"
    )
    sig = inspect.signature(register_fn)
    params = list(sig.parameters.values())

    if len(params) == 1:
        from crs_forge.tools import registry as registry_mod

        tool_cls = getattr(registry_mod, "ToolSpec", None) or getattr(
            registry_mod, "RegisteredTool", None
        )
        if tool_cls is None:
            raise TypeError(f"Unsupported single-arg register signature: {sig}")

        existing_tools = getattr(registry, "_tools", None) or getattr(registry, "tools", None) or {}
        roles: list[Any] = []
        if isinstance(existing_tools, dict):
            for spec in existing_tools.values():
                for r in getattr(spec, "allowed_roles", ()) or ():
                    if r not in roles:
                        roles.append(r)
        if not roles:
            role_enum = getattr(registry_mod, "AgentRole", None)
            roles = (
                list(role_enum)
                if role_enum is not None
                else ["orchestrator", "analyst", "verifier", "patch_generator", "regression_tester", "operator"]
            )

        tool_fields = inspect.signature(tool_cls).parameters
        tool_kwargs: dict[str, Any] = {
            "description": "Run sandboxed pytest/ctest regression checks on a candidate patch.",
            "allowed_roles": tuple(roles),
            "input_schema": {
                "type": "object",
                "properties": {
                    "unified_diff": {"type": "string"},
                    "runner_kind": {"type": "string", "enum": ["pytest", "ctest"]},
                    "test_paths": {"type": "array", "items": {"type": "string"}},
                    "working_dir": {"type": "string"},
                    "build_dir": {"type": "string"},
                    "build_config": {"type": "string"},
                    "test_regex": {"type": "string"},
                },
                "required": ["unified_diff"],
            },
        }
        for k in ("tool_name", "name"):
            if k in tool_fields:
                tool_kwargs[k] = "run_sandboxed_regression"
                break
        for k in ("required_operation", "operation"):
            if k in tool_fields:
                tool_kwargs[k] = OperationCategory.REGRESSION_TEST
                break
        for k in ("handler", "func", "fn", "callback"):
            if k in tool_fields:
                tool_kwargs[k] = _handle_sandboxed_regression
                break

        filtered_kwargs = {k: v for k, v in tool_kwargs.items() if k in tool_fields}
        register_fn(tool_cls(**filtered_kwargs))
    else:
        param_names = {p.name for p in params}
        kwargs: dict[str, Any] = {}
        for k in ("tool_name", "name"):
            if k in param_names:
                kwargs[k] = "run_sandboxed_regression"
                break
        for k in ("required_operation", "operation"):
            if k in param_names:
                kwargs[k] = OperationCategory.REGRESSION_TEST
                break
        for k in ("handler", "func", "fn", "callback"):
            if k in param_names:
                kwargs[k] = _handle_sandboxed_regression
                break
        if (
            "description" in param_names
            and sig.parameters["description"].default is inspect.Parameter.empty
        ):
            kwargs["description"] = (
                "Run sandboxed pytest/ctest regression checks on a candidate patch."
            )

        if len(kwargs) >= 3:
            register_fn(**kwargs)
        else:
            register_fn(
                "run_sandboxed_regression",
                OperationCategory.REGRESSION_TEST,
                _handle_sandboxed_regression,
            )