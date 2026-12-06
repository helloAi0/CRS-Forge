"""Fail-closed Python ctypes client for the compiled C++ Guard Layer (crs_guard_ffi.dll)."""

from __future__ import annotations

import ctypes
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional


class GuardClientError(RuntimeError):
    """Raised when the native Guard Layer DLL cannot be initialized."""


@dataclass(frozen=True)
class GuardDecisionResult:
    """Immutable authorization decision returned by the C++ Guard Layer."""

    decision: str
    is_allowed: bool
    deny_reason: str
    policy_rule_id: str
    required_approval_tier: str
    effective_zone: str
    scope_id: str
    audit_event_id: str
    audit_entry_hash: str
    explanation: str

    @classmethod
    def fail_closed(cls, reason: str, rule_id: str, explanation: str) -> GuardDecisionResult:
        """Constructs a guaranteed DENY result when an FFI or serialization error occurs."""
        return cls(
            decision="DENY",
            is_allowed=False,
            deny_reason=reason,
            policy_rule_id=rule_id,
            required_approval_tier="TIER_4_PROHIBITED",
            effective_zone="UNKNOWN",
            scope_id="",
            audit_event_id="",
            audit_entry_hash="",
            explanation=explanation,
        )

    @classmethod
    def from_json_str(cls, raw_json: str) -> GuardDecisionResult:
        """Parses the JSON decision returned by crs_guard_ffi.dll, failing closed on corruption."""
        try:
            data = json.loads(raw_json)
            if not isinstance(data, dict):
                return cls.fail_closed(
                    "InternalGuardError",
                    "RULE-00-PY-FFI-PARSE",
                    "Guard FFI returned non-object JSON.",
                )

            decision_str = str(data.get("decision", "DENY"))
            deny_reason_str = str(data.get("deny_reason", "InternalGuardError"))
            allowed_flag = bool(data.get("is_allowed", False)) and (
                decision_str == "ALLOW" and deny_reason_str == "None"
            )

            return cls(
                decision="ALLOW" if allowed_flag else "DENY",
                is_allowed=allowed_flag,
                deny_reason=deny_reason_str,
                policy_rule_id=str(data.get("policy_rule_id", "RULE-00-FAIL-CLOSED-DEFAULT")),
                required_approval_tier=str(data.get("required_approval_tier", "TIER_4_PROHIBITED")),
                effective_zone=str(data.get("effective_zone", "UNKNOWN")),
                scope_id=str(data.get("scope_id", "")),
                audit_event_id=str(data.get("audit_event_id", "")),
                audit_entry_hash=str(data.get("audit_entry_hash", "")),
                explanation=str(data.get("explanation", "")),
            )
        except Exception as exc:
            return cls.fail_closed(
                "InternalGuardError",
                "RULE-00-PY-FFI-PARSE",
                f"Failed to parse Guard FFI response: {exc}",
            )


@dataclass(frozen=True)
class AuditChainStatus:
    """Result of verifying the SHA-256 hash chain of the audit log on disk."""

    valid: bool
    error_detail: str


def _discover_default_dll_path() -> Path:
    """Finds crs_guard_ffi.dll from CRS_GUARD_DLL_PATH or standard CMake build folders."""
    env_override = os.environ.get("CRS_GUARD_DLL_PATH", "").strip()
    if env_override:
        return Path(env_override)

    repo_root = Path(__file__).resolve().parents[4]
    candidates = [
        repo_root / "cpp" / "build" / "cpp" / "Release" / "crs_guard_ffi.dll",
        repo_root / "cpp" / "build" / "cpp" / "Debug" / "crs_guard_ffi.dll",
        repo_root / "cpp" / "build" / "Release" / "crs_guard_ffi.dll",
        repo_root / "cpp" / "build" / "Debug" / "crs_guard_ffi.dll",
        repo_root / "cpp" / "build" / "crs_guard_ffi.dll",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate

    return candidates[0]


class GuardClient:
    """
    Python wrapper around the native C++ Guard Layer (crs_guard_ffi.dll).

    Every authorization query is serialized across the C ABI boundary so Python
    agents cannot bypass or mutate C++ policy enforcement state.
    """

    def __init__(
        self,
        audit_log_path: str | Path,
        trusted_public_keys: Optional[Mapping[str, str]] = None,
        clock_skew_tolerance_seconds: int = 30,
        max_nonce_cache_size: int = 10000,
        dll_path: Optional[str | Path] = None,
    ) -> None:
        self._lib: Optional[ctypes.CDLL] = None
        self._handle: Optional[int] = None
        resolved_dll = Path(dll_path) if dll_path is not None else _discover_default_dll_path()
        if not resolved_dll.is_file():
            raise GuardClientError(f"Compiled Guard Layer DLL not found at: {resolved_dll}")

        try:
            self._lib = ctypes.CDLL(str(resolved_dll))
        except OSError as exc:
            raise GuardClientError(f"Failed to load Guard Layer DLL '{resolved_dll}': {exc}") from exc

        self._configure_ffi_signatures()

        config_payload = {
            "audit_log_path": str(audit_log_path),
            "trusted_public_keys": dict(trusted_public_keys or {}),
            "clock_skew_tolerance_seconds": int(clock_skew_tolerance_seconds),
            "max_nonce_cache_size": int(max_nonce_cache_size),
        }
        config_bytes = json.dumps(config_payload).encode("utf-8")

        self._handle = self._lib.crs_guard_create(config_bytes)
        if not self._handle:
            raise GuardClientError(
                "C++ crs_guard_create() returned NULL (check audit_log_path integrity or config)."
            )

    def _configure_ffi_signatures(self) -> None:
        self._lib.crs_guard_create.argtypes = [ctypes.c_char_p]
        self._lib.crs_guard_create.restype = ctypes.c_void_p

        self._lib.crs_guard_authorize_file.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self._lib.crs_guard_authorize_file.restype = ctypes.c_void_p

        self._lib.crs_guard_authorize_json.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_int64,
        ]
        self._lib.crs_guard_authorize_json.restype = ctypes.c_void_p

        self._lib.crs_guard_verify_audit_chain.argtypes = [ctypes.c_void_p]
        self._lib.crs_guard_verify_audit_chain.restype = ctypes.c_void_p

        self._lib.crs_guard_free_string.argtypes = [ctypes.c_void_p]
        self._lib.crs_guard_free_string.restype = None

        self._lib.crs_guard_destroy.argtypes = [ctypes.c_void_p]
        self._lib.crs_guard_destroy.restype = None

    def _consume_c_string(self, ptr: Optional[int]) -> Optional[str]:
        if not ptr:
            return None
        try:
            raw_bytes = ctypes.string_at(ptr)
            return raw_bytes.decode("utf-8")
        finally:
            self._lib.crs_guard_free_string(ptr)

    def authorize_from_scope_file(
        self,
        scope_file_path: str | Path,
        request: Mapping[str, Any],
    ) -> GuardDecisionResult:
        """Evaluates an action request against a signed scope.json file on disk."""
        if not self._handle:
            return GuardDecisionResult.fail_closed(
                "InternalGuardError",
                "RULE-00-PY-CLOSED-HANDLE",
                "GuardClient handle has already been closed.",
            )

        try:
            scope_bytes = str(scope_file_path).encode("utf-8")
            req_bytes = json.dumps(dict(request)).encode("utf-8")
        except Exception as exc:
            return GuardDecisionResult.fail_closed(
                "InternalGuardError",
                "RULE-00-PY-SERIALIZE",
                f"Failed to serialize request payload: {exc}",
            )

        ptr = self._lib.crs_guard_authorize_file(self._handle, scope_bytes, req_bytes)
        raw_response = self._consume_c_string(ptr)
        if raw_response is None:
            return GuardDecisionResult.fail_closed(
                "InternalGuardError",
                "RULE-00-PY-NULL-RESPONSE",
                "C++ Guard Layer returned a NULL response pointer.",
            )

        return GuardDecisionResult.from_json_str(raw_response)

    def authorize_from_scope_json(
        self,
        raw_scope_json: str,
        request: Mapping[str, Any],
        current_epoch_seconds: int,
    ) -> GuardDecisionResult:
        """Evaluates an action request against raw scope JSON at a specific UTC epoch."""
        if not self._handle:
            return GuardDecisionResult.fail_closed(
                "InternalGuardError",
                "RULE-00-PY-CLOSED-HANDLE",
                "GuardClient handle has already been closed.",
            )

        try:
            scope_bytes = raw_scope_json.encode("utf-8")
            req_bytes = json.dumps(dict(request)).encode("utf-8")
        except Exception as exc:
            return GuardDecisionResult.fail_closed(
                "InternalGuardError",
                "RULE-00-PY-SERIALIZE",
                f"Failed to serialize scope or request payload: {exc}",
            )

        ptr = self._lib.crs_guard_authorize_json(
            self._handle,
            scope_bytes,
            req_bytes,
            ctypes.c_int64(current_epoch_seconds),
        )
        raw_response = self._consume_c_string(ptr)
        if raw_response is None:
            return GuardDecisionResult.fail_closed(
                "InternalGuardError",
                "RULE-00-PY-NULL-RESPONSE",
                "C++ Guard Layer returned a NULL response pointer.",
            )

        return GuardDecisionResult.from_json_str(raw_response)

    def verify_audit_chain(self) -> AuditChainStatus:
        """Verifies the SHA-256 hash chain integrity of the underlying audit log."""
        if not self._handle:
            return AuditChainStatus(valid=False, error_detail="GuardClient handle is closed.")

        ptr = self._lib.crs_guard_verify_audit_chain(self._handle)
        raw_response = self._consume_c_string(ptr)
        if raw_response is None:
            return AuditChainStatus(valid=False, error_detail="NULL response from verify_audit_chain.")

        try:
            parsed = json.loads(raw_response)
            return AuditChainStatus(
                valid=bool(parsed.get("valid", False)),
                error_detail=str(parsed.get("error_detail", "")),
            )
        except Exception as exc:
            return AuditChainStatus(valid=False, error_detail=f"Malformed response: {exc}")

    def close(self) -> None:
        """Destroys the underlying C++ GuardEngine instance."""
        if self._handle:
            self._lib.crs_guard_destroy(self._handle)
            self._handle = None

    def __enter__(self) -> GuardClient:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()
