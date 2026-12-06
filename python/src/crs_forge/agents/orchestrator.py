"""Deterministic Multi-Agent Orchestrator coordinating all six specialist roles."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from crs_forge.agents.reasoning import DeterministicReasoningBackend, ReasoningBackend
from crs_forge.agents.specialists import (
    ExploitValidatorAgent,
    PatchEngineerAgent,
    PlannerAgent,
    RegressionVerifierAgent,
    SafetyAuditorAgent,
    VulnAnalystAgent,
)
from crs_forge.models.agent_messages import (
    AgentMessageEnvelope,
    MessageKind,
    PatchProposal,
    VulnerabilityFinding,
)
from crs_forge.models.guard_contracts import TrustZone
from crs_forge.telemetry.structured_logger import StructuredLogger
from crs_forge.tools.registry import PermissionAwareToolRegistry, ScopeBinding


@dataclass(frozen=True)
class CampaignRequest:
    """Input specification for an end-to-end defensive security campaign."""

    correlation_id: str
    operator_id: str
    trust_zone: TrustZone
    project_id: str
    target_files: list[str]
    scope: ScopeBinding
    approval_token: Optional[str] = None


@dataclass(frozen=True)
class OrchestrationRunResult:
    """Complete auditable outcome of a multi-agent orchestration run."""

    correlation_id: str
    status: str  # "COMPLETED" | "PARTIAL_GUARD_DENIED" | "DENIED_BY_GUARD"
    messages: list[AgentMessageEnvelope] = field(default_factory=list)
    findings: list[VulnerabilityFinding] = field(default_factory=list)
    validated_finding_ids: list[str] = field(default_factory=list)
    staged_patches: list[PatchProposal] = field(default_factory=list)
    verified_patch_ids: list[str] = field(default_factory=list)
    guard_rejections: list[AgentMessageEnvelope] = field(default_factory=list)
    safety_audit_passed: bool = False


class MultiAgentOrchestrator:
    """
    Coordinates Planner, VulnAnalyst, ExploitValidator, PatchEngineer,
    RegressionVerifier, and SafetyAuditor through PermissionAwareToolRegistry.
    """

    def __init__(
        self,
        registry: PermissionAwareToolRegistry,
        structured_logger: Optional[StructuredLogger] = None,
        reasoning_backend: Optional[ReasoningBackend] = None,
    ) -> None:
        self._registry = registry
        self._logger = structured_logger
        backend: ReasoningBackend = reasoning_backend or DeterministicReasoningBackend()

        self.planner = PlannerAgent("agent-planner-01", registry, backend)
        self.vuln_analyst = VulnAnalystAgent("agent-vuln-analyst-01", registry, backend)
        self.exploit_validator = ExploitValidatorAgent("agent-exploit-val-01", registry, backend)
        self.patch_engineer = PatchEngineerAgent("agent-patch-eng-01", registry, backend)
        self.regression_verifier = RegressionVerifierAgent("agent-reg-ver-01", registry, backend)
        self.safety_auditor = SafetyAuditorAgent("agent-safety-aud-01", registry, backend)

    def run_campaign(self, campaign: CampaignRequest) -> OrchestrationRunResult:
        """Executes the six-stage defensive pipeline with fail-closed Guard enforcement."""
        transcript: list[AgentMessageEnvelope] = []
        all_findings: list[VulnerabilityFinding] = []
        validated_ids: list[str] = []
        staged_patches: list[PatchProposal] = []
        verified_patch_ids: list[str] = []

        if self._logger is not None:
            self._logger.log_event(
                event_type="campaign_started",
                correlation_id=campaign.correlation_id,
                details={
                    "project_id": campaign.project_id,
                    "trust_zone": campaign.trust_zone.value,
                    "target_count": len(campaign.target_files),
                    "approval_token": campaign.approval_token,
                },
            )

        assignments = self.planner.create_assignments(
            correlation_id=campaign.correlation_id,
            trust_zone=campaign.trust_zone,
            project_id=campaign.project_id,
            targets=campaign.target_files,
        )
        transcript.extend(assignments)

        for target in campaign.target_files:
            findings, snippet, stage2_msgs = self.vuln_analyst.inspect_target(
                operator_id=campaign.operator_id,
                correlation_id=campaign.correlation_id,
                trust_zone=campaign.trust_zone,
                project_id=campaign.project_id,
                target=target,
                scope=campaign.scope,
            )
            transcript.extend(stage2_msgs)
            all_findings.extend(findings)

            for finding in findings:
                confirmed, stage3_msgs = self.exploit_validator.validate_finding(
                    operator_id=campaign.operator_id,
                    correlation_id=campaign.correlation_id,
                    trust_zone=campaign.trust_zone,
                    project_id=campaign.project_id,
                    finding=finding,
                    numbered_snippet=snippet,
                    scope=campaign.scope,
                )
                transcript.extend(stage3_msgs)
                if not confirmed:
                    continue

                validated_ids.append(finding.finding_id)

                proposal, stage4_msgs = self.patch_engineer.propose_and_stage_patch(
                    operator_id=campaign.operator_id,
                    correlation_id=campaign.correlation_id,
                    trust_zone=campaign.trust_zone,
                    project_id=campaign.project_id,
                    finding=finding,
                    numbered_snippet=snippet,
                    scope=campaign.scope,
                    approval_token=campaign.approval_token,
                )
                transcript.extend(stage4_msgs)
                if proposal is None:
                    continue

                staged_patches.append(proposal)

                reg_passed, stage5_msgs = self.regression_verifier.verify_patch(
                    operator_id=campaign.operator_id,
                    correlation_id=campaign.correlation_id,
                    trust_zone=campaign.trust_zone,
                    project_id=campaign.project_id,
                    proposal=proposal,
                    scope=campaign.scope,
                )
                transcript.extend(stage5_msgs)
                if reg_passed:
                    verified_patch_ids.append(proposal.proposal_id)

        audit_passed, audit_verdict = self.safety_auditor.audit_transcript(
            correlation_id=campaign.correlation_id,
            trust_zone=campaign.trust_zone,
            transcript=transcript,
            staged_patches=staged_patches,
        )
        transcript.append(audit_verdict)

        guard_rejections = [
            msg for msg in transcript if msg.message_kind == MessageKind.GUARD_REJECTION
        ]

        if not audit_passed:
            final_status = "DENIED_BY_GUARD"
        elif guard_rejections and len(staged_patches) == 0 and len(all_findings) == 0:
            final_status = "DENIED_BY_GUARD"
        elif guard_rejections:
            final_status = "PARTIAL_GUARD_DENIED"
        else:
            final_status = "COMPLETED"

        if self._logger is not None:
            self._logger.log_event(
                event_type="campaign_finished",
                level="INFO" if final_status == "COMPLETED" else "WARNING",
                correlation_id=campaign.correlation_id,
                details={
                    "status": final_status,
                    "findings_count": len(all_findings),
                    "validated_count": len(validated_ids),
                    "staged_patches_count": len(staged_patches),
                    "verified_patches_count": len(verified_patch_ids),
                    "guard_rejections_count": len(guard_rejections),
                    "safety_audit_passed": audit_passed,
                },
            )

        return OrchestrationRunResult(
            correlation_id=campaign.correlation_id,
            status=final_status,
            messages=transcript,
            findings=all_findings,
            validated_finding_ids=validated_ids,
            staged_patches=staged_patches,
            verified_patch_ids=verified_patch_ids,
            guard_rejections=guard_rejections,
            safety_audit_passed=audit_passed,
        )
