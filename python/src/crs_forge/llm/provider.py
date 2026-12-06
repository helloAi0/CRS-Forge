"""Pluggable OpenAI-compatible LLM client and fenced reasoning backend for CRS-Forge."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Optional

from crs_forge.agents.reasoning import DeterministicReasoningBackend
from crs_forge.llm.prompt_fence import PromptInjectionFence
from crs_forge.llm.structured_validator import LlmValidationError, StructuredOutputValidator
from crs_forge.models.agent_messages import PatchProposal, VulnerabilityFinding
from crs_forge.telemetry.structured_logger import StructuredLogger

HttpJsonTransport = Callable[[str, dict[str, str], dict[str, Any], float], dict[str, Any]]


class LlmProviderError(RuntimeError):
    """Raised fail-closed when the upstream LLM provider is misconfigured or unreachable."""


@dataclass(frozen=True)
class LlmProviderConfig:
    """Configuration for an OpenAI-compatible /v1/chat/completions reasoning provider."""

    base_url: str = "https://api.openai.com/v1"
    api_key: str = ""
    model: str = "gpt-4o-mini"
    timeout_seconds: float = 30.0
    max_retries: int = 1
    temperature: float = 0.0

    @classmethod
    def from_env(cls) -> "LlmProviderConfig":
        return cls(
            base_url=os.environ.get("CRS_LLM_BASE_URL", "https://api.openai.com/v1").strip(),
            api_key=os.environ.get("CRS_LLM_API_KEY", "").strip(),
            model=os.environ.get("CRS_LLM_MODEL", "gpt-4o-mini").strip(),
            timeout_seconds=float(os.environ.get("CRS_LLM_TIMEOUT_SECONDS", "30.0")),
            max_retries=int(os.environ.get("CRS_LLM_MAX_RETRIES", "1")),
        )


def _default_urllib_transport(
    endpoint_url: str,
    headers: dict[str, str],
    body: dict[str, Any],
    timeout_seconds: float,
) -> dict[str, Any]:
    encoded = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(endpoint_url, data=encoded, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            raw_bytes = resp.read()
            return json.loads(raw_bytes.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        raise LlmProviderError(f"Upstream LLM HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise LlmProviderError(f"Upstream LLM transport error: {exc}") from exc


class OpenAICompatibleLlmClient:
    """Zero-dependency OpenAI-compatible chat completions client with injectable transport."""

    def __init__(
        self,
        config: LlmProviderConfig,
        transport: Optional[HttpJsonTransport] = None,
    ) -> None:
        self._config = config
        self._transport = transport or _default_urllib_transport

    @property
    def config(self) -> LlmProviderConfig:
        return self._config

    def _is_local_endpoint(self) -> bool:
        lower = self._config.base_url.lower()
        return lower.startswith("http://localhost") or lower.startswith("http://127.0.0.1")

    def complete_json(self, *, system_prompt: str, user_prompt: str) -> str:
        if self._transport is _default_urllib_transport and not self._config.api_key and not self._is_local_endpoint():
            raise LlmProviderError(
                "CRS_LLM_API_KEY is not configured for remote LLM endpoint."
            )

        endpoint = self._config.base_url.rstrip("/") + "/chat/completions"
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self._config.api_key:
            headers["Authorization"] = f"Bearer {self._config.api_key}"

        payload: dict[str, Any] = {
            "model": self._config.model,
            "temperature": self._config.temperature,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }

        last_err: Optional[Exception] = None
        attempts = max(1, self._config.max_retries + 1)
        for _ in range(attempts):
            try:
                response_obj = self._transport(
                    endpoint,
                    headers,
                    payload,
                    self._config.timeout_seconds,
                )
                choices = response_obj.get("choices")
                if not isinstance(choices, list) or not choices:
                    raise LlmProviderError("LLM response contained no choices.")
                message = choices[0].get("message", {})
                content = message.get("content")
                if not isinstance(content, str) or not content.strip():
                    raise LlmProviderError("LLM response message content was empty.")
                return content
            except LlmProviderError as exc:
                last_err = exc

        raise LlmProviderError(f"LLM completion failed after {attempts} attempt(s): {last_err}")


class FencedLlmReasoningBackend:
    """
    Drop-in replacement for DeterministicReasoningBackend that wraps untrusted code
    in PromptInjectionFence and enforces StructuredOutputValidator on every LLM output.
    """

    def __init__(
        self,
        client: OpenAICompatibleLlmClient,
        *,
        fence: Optional[PromptInjectionFence] = None,
        validator: Optional[StructuredOutputValidator] = None,
        logger: Optional[StructuredLogger] = None,
        fallback_to_deterministic: bool = False,
    ) -> None:
        self._client = client
        self._fence = fence or PromptInjectionFence()
        self._validator = validator or StructuredOutputValidator()
        self._logger = logger
        self._fallback_to_deterministic = fallback_to_deterministic
        self._deterministic = DeterministicReasoningBackend()

    def _log(self, event_type: str, level: str, correlation_id: str, details: dict[str, Any]) -> None:
        if self._logger is not None:
            self._logger.log_event(
                event_type=event_type,
                level=level,
                correlation_id=correlation_id,
                details=details,
            )

    def analyze_snippet(
        self,
        *,
        file_path: str,
        numbered_snippet: str,
        correlation_id: str,
    ) -> list[VulnerabilityFinding]:
        fenced = self._fence.build_analysis_prompt(
            file_path=file_path,
            numbered_snippet=numbered_snippet,
        )
        if fenced.has_injection_signals:
            self._log(
                "prompt_injection_signals_fenced",
                "WARNING",
                correlation_id,
                {
                    "file_path": file_path,
                    "nonce": fenced.nonce,
                    "sanitized_escapes_count": fenced.sanitized_escapes_count,
                    "patterns": [s.pattern_name for s in fenced.injection_signals],
                },
            )

        try:
            raw_json = self._client.complete_json(
                system_prompt=fenced.system_prompt,
                user_prompt=fenced.user_prompt,
            )
            findings = self._validator.validate_findings(
                raw_response_text=raw_json,
                file_path=file_path,
                numbered_snippet=numbered_snippet,
                correlation_id=correlation_id,
            )
            self._log(
                "llm_analysis_validated",
                "INFO",
                correlation_id,
                {
                    "file_path": file_path,
                    "model": self._client.config.model,
                    "findings_count": len(findings),
                },
            )
            return findings
        except (LlmProviderError, LlmValidationError) as exc:
            self._log(
                "llm_analysis_failed",
                "WARNING" if self._fallback_to_deterministic else "ERROR",
                correlation_id,
                {
                    "file_path": file_path,
                    "error": str(exc),
                    "fallback_enabled": self._fallback_to_deterministic,
                },
            )
            if self._fallback_to_deterministic:
                return self._deterministic.analyze_snippet(
                    file_path=file_path,
                    numbered_snippet=numbered_snippet,
                    correlation_id=correlation_id,
                )
            raise

    def propose_patch(
        self,
        *,
        finding: VulnerabilityFinding,
        numbered_snippet: str,
        correlation_id: str,
    ) -> Optional[PatchProposal]:
        fenced = self._fence.build_patch_prompt(
            file_path=finding.file_path,
            cwe_id=finding.cwe_id,
            line_start=finding.line_start,
            line_end=finding.line_end,
            finding_summary=finding.summary,
            numbered_snippet=numbered_snippet,
        )
        if fenced.has_injection_signals:
            self._log(
                "prompt_injection_signals_fenced",
                "WARNING",
                correlation_id,
                {
                    "file_path": finding.file_path,
                    "nonce": fenced.nonce,
                    "sanitized_escapes_count": fenced.sanitized_escapes_count,
                    "patterns": [s.pattern_name for s in fenced.injection_signals],
                },
            )

        try:
            raw_json = self._client.complete_json(
                system_prompt=fenced.system_prompt,
                user_prompt=fenced.user_prompt,
            )
            proposal = self._validator.validate_patch(
                raw_response_text=raw_json,
                finding=finding,
                correlation_id=correlation_id,
            )
            self._log(
                "llm_patch_validated",
                "INFO",
                correlation_id,
                {
                    "finding_id": finding.finding_id,
                    "staged": proposal is not None,
                },
            )
            return proposal
        except (LlmProviderError, LlmValidationError) as exc:
            self._log(
                "llm_patch_failed",
                "WARNING" if self._fallback_to_deterministic else "ERROR",
                correlation_id,
                {
                    "finding_id": finding.finding_id,
                    "error": str(exc),
                    "fallback_enabled": self._fallback_to_deterministic,
                },
            )
            if self._fallback_to_deterministic:
                return self._deterministic.propose_patch(
                    finding=finding,
                    numbered_snippet=numbered_snippet,
                    correlation_id=correlation_id,
                )
            raise


    def assess_finding_safety(
        self,
        *,
        finding: VulnerabilityFinding,
        numbered_snippet: str,
    ) -> Any:
        return self._deterministic.assess_finding_safety(
            finding=finding,
            numbered_snippet=numbered_snippet,
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._deterministic, name)


def build_reasoning_backend_from_mode(
    mode: str,
    *,
    logger: Optional[StructuredLogger] = None,
    config: Optional[LlmProviderConfig] = None,
    transport: Optional[HttpJsonTransport] = None,
) -> DeterministicReasoningBackend | FencedLlmReasoningBackend:
    """Factory returning the configured reasoning backend for deterministic, llm_strict, or llm_hybrid modes."""
    normalized = mode.strip().lower()
    if normalized == "deterministic":
        return DeterministicReasoningBackend()
    if normalized in ("llm_strict", "llm_hybrid"):
        cfg = config or LlmProviderConfig.from_env()
        client = OpenAICompatibleLlmClient(cfg, transport=transport)
        return FencedLlmReasoningBackend(
            client,
            logger=logger,
            fallback_to_deterministic=(normalized == "llm_hybrid"),
        )
    raise ValueError(f"Unsupported reasoning_mode: '{mode}'")
