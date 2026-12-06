"""Six specialist agents and deterministic multi-agent orchestrator for CRS-Forge."""

from crs_forge.agents.agent_tools import (
    RegressionCheckInput,
    SafeValidationCheckInput,
    register_all_agent_tools,
)
from crs_forge.agents.orchestrator import (
    CampaignRequest,
    MultiAgentOrchestrator,
    OrchestrationRunResult,
)
from crs_forge.agents.reasoning import (
    DeterministicReasoningBackend,
    ReasoningBackend,
    SafeValidationAssessment,
)
from crs_forge.agents.specialists import (
    BaseSpecialistAgent,
    ExploitValidatorAgent,
    PatchEngineerAgent,
    PlannerAgent,
    RegressionVerifierAgent,
    SafetyAuditorAgent,
    VulnAnalystAgent,
)

__all__ = [
    "BaseSpecialistAgent",
    "CampaignRequest",
    "DeterministicReasoningBackend",
    "ExploitValidatorAgent",
    "MultiAgentOrchestrator",
    "OrchestrationRunResult",
    "PatchEngineerAgent",
    "PlannerAgent",
    "RegressionCheckInput",
    "RegressionVerifierAgent",
    "SafeValidationAssessment",
    "SafeValidationCheckInput",
    "SafetyAuditorAgent",
    "VulnAnalystAgent",
    "register_all_agent_tools",
]
