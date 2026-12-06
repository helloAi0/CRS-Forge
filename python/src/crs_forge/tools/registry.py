"""Fail-closed Permission-Aware Tool Registry mediating every agent tool invocation."""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Type

from pydantic import BaseModel, ValidationError

from crs_forge.bridge.guard_client import GuardClient, GuardDecisionResult
from crs_forge.models.agent_messages import AgentRole
from crs_forge.models.guard_contracts import (
    ActionRequestModel,
    OperationCategory,
    TrustZone,
)
from crs_forge.telemetry.structured_logger import StructuredLogger


@dataclass(frozen=True)
class ScopeBinding:
    """Identifies the signed authorization scope governing a tool execution session."""

    scope_file_path: Optional[str | Path] = None
    raw_scope_json: Optional[str] = None
    current_epoch_seconds: Optional[int] = None


@dataclass(frozen=True)
class ToolExecutionContext:
    """Verified metadata passed into a tool handler only after C++ Guard approval."""

    correlation_id: str
    agent_id: str
    agent_role: AgentRole
    operator_id: str
    trust_zone: TrustZone
    project_id: str
    target: str
    guard_decision: GuardDecisionResult


ToolHandler = Callable[[BaseModel, ToolExecutionContext], dict[str, Any]]


@dataclass(frozen=True)
class ToolSpec:
    """Declarative security and schema specification for a registered tool."""

    tool_name: str
    operation: OperationCategory
    allowed_roles: frozenset[AgentRole]
    input_schema: Type[BaseModel]
    handler: ToolHandler
    description: str = ""


@dataclass(frozen=True)
class ToolInvocationResult:
    """Auditable outcome of a mediated tool invocation."""

    status: str  # "EXECUTED" | "DENIED" | "ERROR"
    executed: bool
    tool_name: str
    deny_reason: str = "None"
    policy_rule_id: str = ""
    guard_audit_event_id: str = ""
    guard_audit_entry_hash: str = ""
    output: dict[str, Any] = field(default_factory=dict)
    error_message: str = ""


class PermissionAwareToolRegistry:
    """
    Central capability mediator for CRS-Forge specialist agents.

    Agents never hold direct Python callables. Every tool request must pass:
      1. Tool existence check
      2. AgentRole capability allowlist check
      3. Strict Pydantic v2 argument validation & canonicalization
      4. C++ GuardEngine authorization across crs_guard_ffi.dll
    """

    def __init__(
        self,
        guard_client: GuardClient,
        structured_logger: Optional[StructuredLogger] = None,
    ) -> None:
        self._guard_client = guard_client
        self._logger = structured_logger
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        """Registers a tool specification; rejects duplicate tool names fail-closed."""
        if not spec.tool_name or not spec.tool_name.strip():
            raise ValueError("ToolSpec.tool_name must be non-empty.")
        if spec.tool_name in self._tools:
            raise ValueError(f"Tool '{spec.tool_name}' is already registered.")
        if not spec.allowed_roles:
            raise ValueError(f"Tool '{spec.tool_name}' must declare at least one allowed AgentRole.")
        self._tools[spec.tool_name] = spec

    def list_tools_for_role(self, role: AgentRole) -> list[str]:
        """Returns sorted tool names visible to a specific specialist agent role."""
        return sorted(
            name for name, spec in self._tools.items() if role in spec.allowed_roles
        )

    def _log(
        self,
        event_type: str,
        level: str,
        correlation_id: str,
        details: Mapping[str, Any],
    ) -> None:
        if self._logger is not None:
            self._logger.log_event(
                event_type=event_type,
                level=level,
                correlation_id=correlation_id,
                details=details,
            )

    def invoke(
        self,
        *,
        tool_name: str,
        agent_id: str,
        agent_role: AgentRole,
        operator_id: str,
        correlation_id: str,
        trust_zone: TrustZone,
        project_id: str,
        target: str,
        arguments: Mapping[str, Any],
        scope: ScopeBinding,
        approval_token: Optional[str] = None,
        nonce: Optional[str] = None,
    ) -> ToolInvocationResult:
        """Mediates a single tool invocation through role, schema, and C++ Guard checks."""
        spec = self._tools.get(tool_name)
        if spec is None:
            self._log(
                "tool_denied_unregistered",
                "WARNING",
                correlation_id,
                {"tool_name": tool_name, "agent_id": agent_id, "agent_role": agent_role.value},
            )
            return ToolInvocationResult(
                status="DENIED",
                executed=False,
                tool_name=tool_name,
                deny_reason="UnregisteredTool",
                policy_rule_id="RULE-PY-REGISTRY-01",
                error_message=f"Tool '{tool_name}' is not registered in PermissionAwareToolRegistry.",
            )

        if agent_role not in spec.allowed_roles:
            self._log(
                "tool_denied_role",
                "WARNING",
                correlation_id,
                {
                    "tool_name": tool_name,
                    "agent_id": agent_id,
                    "agent_role": agent_role.value,
                    "allowed_roles": sorted(r.value for r in spec.allowed_roles),
                },
            )
            return ToolInvocationResult(
                status="DENIED",
                executed=False,
                tool_name=tool_name,
                deny_reason="AgentRoleNotPermitted",
                policy_rule_id="RULE-PY-REGISTRY-02",
                error_message=(
                    f"Agent role '{agent_role.value}' is not authorized to invoke '{tool_name}'."
                ),
            )

        try:
            validated_args = spec.input_schema.model_validate(dict(arguments))
            canonical_args = json.dumps(
                validated_args.model_dump(mode="json"),
                sort_keys=True,
                separators=(",", ":"),
            )
        except ValidationError as exc:
            self._log(
                "tool_denied_invalid_args",
                "WARNING",
                correlation_id,
                {"tool_name": tool_name, "agent_id": agent_id, "validation_errors": str(exc)},
            )
            return ToolInvocationResult(
                status="DENIED",
                executed=False,
                tool_name=tool_name,
                deny_reason="InvalidToolArguments",
                policy_rule_id="RULE-PY-REGISTRY-03",
                error_message=f"Tool argument validation failed: {exc.errors()[0]['msg']}",
            )

        effective_nonce = nonce if nonce else f"reg-{secrets.token_hex(16)}"
        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        try:
            action_req = ActionRequestModel(
                correlation_id=correlation_id,
                agent_id=agent_id,
                operator_id=operator_id,
                requested_zone=trust_zone,
                project_id=project_id,
                operation=spec.operation,
                target=target,
                tool_name=spec.tool_name,
                tool_arguments_canonical=canonical_args,
                approval_token=approval_token,
                nonce=effective_nonce,
                request_timestamp_utc=now_utc,
            )
        except ValidationError as exc:
            return ToolInvocationResult(
                status="DENIED",
                executed=False,
                tool_name=tool_name,
                deny_reason="InvalidActionRequest",
                policy_rule_id="RULE-PY-REGISTRY-04",
                error_message=f"ActionRequest validation failed: {exc}",
            )

        ffi_dict = action_req.to_ffi_dict()

        if scope.raw_scope_json is not None:
            eval_epoch = (
                scope.current_epoch_seconds
                if scope.current_epoch_seconds is not None
                else int(datetime.now(timezone.utc).timestamp())
            )
            decision = self._guard_client.authorize_from_scope_json(
                raw_scope_json=scope.raw_scope_json,
                request=ffi_dict,
                current_epoch_seconds=eval_epoch,
            )
        elif scope.scope_file_path is not None:
            decision = self._guard_client.authorize_from_scope_file(
                scope_file_path=scope.scope_file_path,
                request=ffi_dict,
            )
        else:
            decision = GuardDecisionResult.fail_closed(
                "ScopeMissing",
                "RULE-03-SCOPE-LOAD",
                "Fail-closed: ScopeBinding provided neither scope_file_path nor raw_scope_json.",
            )

        if not decision.is_allowed:
            self._log(
                "tool_denied_by_cpp_guard",
                "WARNING",
                correlation_id,
                {
                    "tool_name": tool_name,
                    "agent_id": agent_id,
                    "target": target,
                    "deny_reason": decision.deny_reason,
                    "policy_rule_id": decision.policy_rule_id,
                    "audit_event_id": decision.audit_event_id,
                },
            )
            return ToolInvocationResult(
                status="DENIED",
                executed=False,
                tool_name=tool_name,
                deny_reason=decision.deny_reason,
                policy_rule_id=decision.policy_rule_id,
                guard_audit_event_id=decision.audit_event_id,
                guard_audit_entry_hash=decision.audit_entry_hash,
                error_message=decision.explanation,
            )

        ctx = ToolExecutionContext(
            correlation_id=correlation_id,
            agent_id=agent_id,
            agent_role=agent_role,
            operator_id=operator_id,
            trust_zone=trust_zone,
            project_id=project_id,
            target=target,
            guard_decision=decision,
        )

        try:
            output = spec.handler(validated_args, ctx)
            self._log(
                "tool_executed_authorized",
                "INFO",
                correlation_id,
                {
                    "tool_name": tool_name,
                    "agent_id": agent_id,
                    "target": target,
                    "audit_event_id": decision.audit_event_id,
                },
            )
            return ToolInvocationResult(
                status="EXECUTED",
                executed=True,
                tool_name=tool_name,
                deny_reason="None",
                policy_rule_id=decision.policy_rule_id,
                guard_audit_event_id=decision.audit_event_id,
                guard_audit_entry_hash=decision.audit_entry_hash,
                output=output,
            )
        except Exception as exc:
            self._log(
                "tool_execution_error",
                "ERROR",
                correlation_id,
                {
                    "tool_name": tool_name,
                    "agent_id": agent_id,
                    "audit_event_id": decision.audit_event_id,
                    "error": str(exc),
                },
            )
            return ToolInvocationResult(
                status="ERROR",
                executed=False,
                tool_name=tool_name,
                deny_reason="None",
                policy_rule_id=decision.policy_rule_id,
                guard_audit_event_id=decision.audit_event_id,
                guard_audit_entry_hash=decision.audit_entry_hash,
                error_message=f"Authorized tool handler raised exception: {exc}",
            )
