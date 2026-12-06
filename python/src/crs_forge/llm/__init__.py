"""Pluggable LLM reasoning provider with nonce prompt-injection fencing and strict validation."""

from crs_forge.llm.prompt_fence import (
    FencedPromptPayload,
    PromptInjectionFence,
    PromptInjectionSignal,
)
from crs_forge.llm.provider import (
    FencedLlmReasoningBackend,
    LlmProviderConfig,
    LlmProviderError,
    OpenAICompatibleLlmClient,
    build_reasoning_backend_from_mode,
)
from crs_forge.llm.structured_validator import (
    LlmAnalysisEnvelope,
    LlmFindingCandidate,
    LlmPatchCandidate,
    LlmPatchEnvelope,
    LlmValidationError,
    StructuredOutputValidator,
)

__all__ = [
    "FencedLlmReasoningBackend",
    "FencedPromptPayload",
    "LlmAnalysisEnvelope",
    "LlmFindingCandidate",
    "LlmPatchCandidate",
    "LlmPatchEnvelope",
    "LlmProviderConfig",
    "LlmProviderError",
    "OpenAICompatibleLlmClient",
    "PromptInjectionFence",
    "PromptInjectionSignal",
    "StructuredOutputValidator",
    "build_reasoning_backend_from_mode",
]
