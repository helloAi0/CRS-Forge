"""Secret-redacting structured JSONL logger for Python operational telemetry."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

_SENSITIVE_KEY_MARKERS = (
    "approval_token",
    "password",
    "secret",
    "private_key",
    "signature_base64",
    "api_key",
    "bearer",
)


def redact_sensitive_fields(value: Any) -> Any:
    """Recursively scrubs sensitive keys so secrets are never written to operational logs."""
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).lower()
            if any(marker in key_lower for marker in _SENSITIVE_KEY_MARKERS):
                sanitized[str(k)] = "[REDACTED]" if v not in (None, "") else None
            else:
                sanitized[str(k)] = redact_sensitive_fields(v)
        return sanitized
    if isinstance(value, list):
        return [redact_sensitive_fields(item) for item in value]
    return value


class StructuredLogger:
    """Thread-safe append-only JSONL operational logger with automatic secret redaction."""

    def __init__(self, log_path: str | Path) -> None:
        self._log_path = Path(log_path)
        self._log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    @property
    def log_path(self) -> Path:
        return self._log_path

    def log_event(
        self,
        event_type: str,
        level: str = "INFO",
        correlation_id: str = "",
        details: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Writes a single deterministic JSON telemetry line to disk."""
        record: dict[str, Any] = {
            "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "level": level.upper(),
            "event_type": event_type,
            "correlation_id": correlation_id,
            "details": redact_sensitive_fields(dict(details or {})),
        }
        serialized = json.dumps(record, sort_keys=True, separators=(",", ":"))
        with self._lock:
            with self._log_path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(serialized + "\n")
        return record
