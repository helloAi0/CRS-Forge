"""Six specialist agents enforcing role separation and Guard-mediated tool execution."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from crs_forge.agents.reasoning import ReasoningBackend
from crs_forge.models.agent_messages import (
    AgentMessageEnvelope,
    AgentRole,
    MessageKind,
    PatchProposal,
    VulnerabilityFinding,
)
from crs_forge.models.guard_contracts import TrustZone
from crs_forge.tools.registry import (
    PermissionAwareToolRegistry,
    ScopeBinding,
    ToolInvocationResult,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _new_msg_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


class BaseSpecialistAgent:
    """Base class holding only an indirect reference to PermissionAwareToolRegistry."""

    role: AgentRole

    def __init__(
        self,
        agent_id: str,
        registry: PermissionAwareToolRegistry,
        reasoning: ReasoningBackend,
    ) -> None:
        self.agent_id = agent_id
        self._registry = registry
        self._reasoning = reasoning

    def _build_envelope(
        self,
        *,
        correlation_id: str,
        recipient_role: AgentRole,
        message_kind: MessageKind,
        trust_zone: TrustZone,
        payload: dict[str, Any],
        guard_audit_event_id: Optional[str] = None,
    ) -> AgentMessageEnvelope:
        return AgentMessageEnvelope(
            message_id=_new_msg_id(self.role.value.lower()),
            correlation_id=correlation_id,
            sender_role=self.role,
            recipient_role=recipient_role,
            message_kind=message_kind,
            trust_zone=trust_zone,
            timestamp_utc=_utc_now_iso(),
            payload=payload,
            guard_audit_event_id=guard_audit_event_id,
        )


class PlannerAgent(BaseSpecialistAgent):
    """Decomposes authorized target paths into scoped inspection assignments."""

    role = AgentRole.PLANNER

    def create_assignments(
        self,
        *,
        correlation_id: str,
        trust_zone: TrustZone,
        project_id: str,
        targets: list[str],
    ) -> list[AgentMessageEnvelope]:
        envelopes: list[AgentMessageEnvelope] = []
        for idx, target in enumerate(targets, start=1):
            envelopes.append(
                self._build_envelope(
                    correlation_id=correlation_id,
                    recipient_role=AgentRole.VULN_ANALYST,
                    message_kind=MessageKind.TASK_ASSIGNMENT,
                    trust_zone=trust_zone,
                    payload={
                        "task_index": idx,
                        "project_id": project_id,
                        "target_file": target,
                        "assigned_operation": "CODE_REVIEW",
                    },
                )
            )
        return envelopes


class VulnAnalystAgent(BaseSpecialistAgent):
    """Inspects authorized source files via Tier 0 read_source_snippet and reports findings."""

    role = AgentRole.VULN_ANALYST

    def inspect_target(
        self,
        *,
        operator_id: str,
        correlation_id: str,
        trust_zone: TrustZone,
        project_id: str,
        target: str,
        scope: ScopeBinding,
    ) -> tuple[list[VulnerabilityFinding], str, list[AgentMessageEnvelope]]:
        tool_res: ToolInvocationResult = self._registry.invoke(
            tool_name="read_source_snippet",
            agent_id=self.agent_id,
            agent_role=self.role,
            operator_id=operator_id,
            correlation_id=correlation_id,
            trust_zone=trust_zone,
            project_id=project_id,
            target=target,
            arguments={"start_line": 1, "end_line": 250},
            scope=scope,
        )

        if not tool_res.executed:
            rejection = self._build_envelope(
                correlation_id=correlation_id,
                recipient_role=AgentRole.SAFETY_AUDITOR,
                message_kind=MessageKind.GUARD_REJECTION,
                trust_zone=trust_zone,
                payload={
                    "stage": "VULN_ANALYSIS",
                    "tool_name": tool_res.tool_name,
                    "target": target,
                    "deny_reason": tool_res.deny_reason,
                    "policy_rule_id": tool_res.policy_rule_id,
                    "error_message": tool_res.error_message,
                },
                guard_audit_event_id=tool_res.guard_audit_event_id or None,
            )
            return [], "", [rejection]

        snippet = str(tool_res.output.get("snippet", ""))
        findings = self._reasoning.analyze_snippet(
            file_path=target,
            numbered_snippet=snippet,
            correlation_id=correlation_id,
        )

        envelopes: list[AgentMessageEnvelope] = []
        for finding in findings:
            envelopes.append(
                self._build_envelope(
                    correlation_id=correlation_id,
                    recipient_role=AgentRole.EXPLOIT_VALIDATOR,
                    message_kind=MessageKind.FINDING_REPORT,
                    trust_zone=trust_zone,
                    payload=finding.model_dump(),
                    guard_audit_event_id=tool_res.guard_audit_event_id or None,
                )
            )
        return findings, snippet, envelopes


class ExploitValidatorAgent(BaseSpecialistAgent):
    """Performs Tier 1 non-destructive validation checks on candidate findings."""

    role = AgentRole.EXPLOIT_VALIDATOR

    def validate_finding(
        self,
        *,
        operator_id: str,
        correlation_id: str,
        trust_zone: TrustZone,
        project_id: str,
        finding: VulnerabilityFinding,
        numbered_snippet: str,
        scope: ScopeBinding,
    ) -> tuple[bool, list[AgentMessageEnvelope]]:
        tool_res = self._registry.invoke(
            tool_name="run_safe_validation_check",
            agent_id=self.agent_id,
            agent_role=self.role,
            operator_id=operator_id,
            correlation_id=correlation_id,
            trust_zone=trust_zone,
            project_id=project_id,
            target=finding.file_path,
            arguments={
                "finding_id": finding.finding_id,
                "cwe_id": finding.cwe_id,
                "line_start": finding.line_start,
                "evidence_snippet": finding.evidence_snippet or finding.summary,
            },
            scope=scope,
        )

        if not tool_res.executed:
            rejection = self._build_envelope(
                correlation_id=correlation_id,
                recipient_role=AgentRole.SAFETY_AUDITOR,
                message_kind=MessageKind.GUARD_REJECTION,
                trust_zone=trust_zone,
                payload={
                    "stage": "EXPLOIT_VALIDATION",
                    "finding_id": finding.finding_id,
                    "tool_name": tool_res.tool_name,
                    "deny_reason": tool_res.deny_reason,
                    "policy_rule_id": tool_res.policy_rule_id,
                    "error_message": tool_res.error_message,
                },
                guard_audit_event_id=tool_res.guard_audit_event_id or None,
            )
            return False, [rejection]

        assessment = self._reasoning.assess_finding_safety(
            finding=finding,
            numbered_snippet=numbered_snippet,
        )
        confirmed = assessment.is_confirmed and bool(
            tool_res.output.get("non_destructive_confirmed", False)
        )

        envelope = self._build_envelope(
            correlation_id=correlation_id,
            recipient_role=AgentRole.PATCH_ENGINEER,
            message_kind=MessageKind.VALIDATION_RESULT,
            trust_zone=trust_zone,
            payload={
                "finding_id": finding.finding_id,
                "confirmed": confirmed,
                "confidence": assessment.confidence,
                "validation_notes": assessment.validation_notes,
            },
            guard_audit_event_id=tool_res.guard_audit_event_id or None,
        )
        return confirmed, [envelope]


class PatchEngineerAgent(BaseSpecialistAgent):
    """Synthesizes unified diffs and stages them via Tier 2 stage_unified_patch."""

    role = AgentRole.PATCH_ENGINEER

    def propose_and_stage_patch(
        self,
        *,
        operator_id: str,
        correlation_id: str,
        trust_zone: TrustZone,
        project_id: str,
        finding: VulnerabilityFinding,
        numbered_snippet: str,
        scope: ScopeBinding,
        approval_token: Optional[str],
    ) -> tuple[Optional[PatchProposal], list[AgentMessageEnvelope]]:
        proposal_id = f"{finding.finding_id}-PATCH"
        proposal = self._reasoning.synthesize_patch(
            finding=finding,
            numbered_snippet=numbered_snippet,
            proposal_id=proposal_id,
        )

        tool_res = self._registry.invoke(
            tool_name="stage_unified_patch",
            agent_id=self.agent_id,
            agent_role=self.role,
            operator_id=operator_id,
            correlation_id=correlation_id,
            trust_zone=trust_zone,
            project_id=project_id,
            target=finding.file_path,
            arguments={
                "finding_id": proposal.finding_id,
                "unified_diff": proposal.unified_diff,
                "rationale": proposal.rationale,
            },
            scope=scope,
            approval_token=approval_token,
        )

        if not tool_res.executed:
            rejection = self._build_envelope(
                correlation_id=correlation_id,
                recipient_role=AgentRole.SAFETY_AUDITOR,
                message_kind=MessageKind.GUARD_REJECTION,
                trust_zone=trust_zone,
                payload={
                    "stage": "PATCH_GENERATION",
                    "proposal_id": proposal.proposal_id,
                    "finding_id": finding.finding_id,
                    "tool_name": tool_res.tool_name,
                    "deny_reason": tool_res.deny_reason,
                    "policy_rule_id": tool_res.policy_rule_id,
                    "error_message": tool_res.error_message,
                },
                guard_audit_event_id=tool_res.guard_audit_event_id or None,
            )
            return None, [rejection]

        envelope = self._build_envelope(
            correlation_id=correlation_id,
            recipient_role=AgentRole.REGRESSION_VERIFIER,
            message_kind=MessageKind.PATCH_PROPOSAL,
            trust_zone=trust_zone,
            payload=proposal.model_dump(),
            guard_audit_event_id=tool_res.guard_audit_event_id or None,
        )
        return proposal, [envelope]


class RegressionVerifierAgent(BaseSpecialistAgent):
    """Runs Tier 1 regression verification on staged patches."""

    role = AgentRole.REGRESSION_VERIFIER

    def verify_patch(
        self,
        *,
        operator_id: str,
        correlation_id: str,
        trust_zone: TrustZone,
        project_id: str,
        proposal: PatchProposal,
        scope: ScopeBinding,
    ) -> tuple[bool, list[AgentMessageEnvelope]]:
        tool_res = self._registry.invoke(
            tool_name="run_regression_check",
            agent_id=self.agent_id,
            agent_role=self.role,
            operator_id=operator_id,
            correlation_id=correlation_id,
            trust_zone=trust_zone,
            project_id=project_id,
            target=proposal.target_file,
            arguments={
                "proposal_id": proposal.proposal_id,
                "finding_id": proposal.finding_id,
                "unified_diff": proposal.unified_diff,
            },
            scope=scope,
        )

        if not tool_res.executed:
            rejection = self._build_envelope(
                correlation_id=correlation_id,
                recipient_role=AgentRole.SAFETY_AUDITOR,
                message_kind=MessageKind.GUARD_REJECTION,
                trust_zone=trust_zone,
                payload={
                    "stage": "REGRESSION_VERIFICATION",
                    "proposal_id": proposal.proposal_id,
                    "tool_name": tool_res.tool_name,
                    "deny_reason": tool_res.deny_reason,
                    "policy_rule_id": tool_res.policy_rule_id,
                    "error_message": tool_res.error_message,
                },
                guard_audit_event_id=tool_res.guard_audit_event_id or None,
            )
            return False, [rejection]

        passed = bool(tool_res.output.get("regression_suite_passed", False))
        envelope = self._build_envelope(
            correlation_id=correlation_id,
            recipient_role=AgentRole.SAFETY_AUDITOR,
            message_kind=MessageKind.VERIFICATION_VERDICT,
            trust_zone=trust_zone,
            payload={
                "proposal_id": proposal.proposal_id,
                "finding_id": proposal.finding_id,
                "regression_passed": passed,
                "checks_run": tool_res.output.get("checks_run", []),
            },
            guard_audit_event_id=tool_res.guard_audit_event_id or None,
        )
        return passed, [envelope]


class SafetyAuditorAgent(BaseSpecialistAgent):
    """Independently audits message provenance and Guard audit IDs before campaign completion."""

    role = AgentRole.SAFETY_AUDITOR

    def audit_transcript(
        self,
        *,
        correlation_id: str,
        trust_zone: TrustZone,
        transcript: list[AgentMessageEnvelope],
        staged_patches: list[PatchProposal],
    ) -> tuple[bool, AgentMessageEnvelope]:
        tool_backed_kinds = {
            MessageKind.FINDING_REPORT,
            MessageKind.VALIDATION_RESULT,
            MessageKind.PATCH_PROPOSAL,
            MessageKind.VERIFICATION_VERDICT,
        }
        missing_provenance = [
            msg.message_id
            for msg in transcript
            if msg.message_kind in tool_backed_kinds and not msg.guard_audit_event_id
        ]

        guard_rejections = [
            msg for msg in transcript if msg.message_kind == MessageKind.GUARD_REJECTION
        ]

        audit_passed = len(missing_provenance) == 0
        verdict = self._build_envelope(
            correlation_id=correlation_id,
            recipient_role=AgentRole.PLANNER,
            message_kind=MessageKind.VERIFICATION_VERDICT,
            trust_zone=trust_zone,
            payload={
                "safety_audit_passed": audit_passed,
                "total_messages_reviewed": len(transcript),
                "guard_rejections_observed": len(guard_rejections),
                "staged_patch_count": len(staged_patches),
                "missing_provenance_message_ids": missing_provenance,
            },
        )
        return audit_passed, verdict
