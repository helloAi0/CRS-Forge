"""FastAPI REST boundary wiring validated Python requests to the C++ Guard Layer."""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any, AsyncIterator, Mapping, Optional

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse

from crs_forge import __version__
from crs_forge.agents import CampaignRequest, MultiAgentOrchestrator
from crs_forge.api.console_ui import render_operator_console_html
from crs_forge.bridge.guard_client import GuardClient, GuardClientError, GuardDecisionResult
from crs_forge.llm import (
    LlmProviderError,
    LlmValidationError,
    PromptInjectionFence,
    build_reasoning_backend_from_mode,
)
from crs_forge.models.agent_messages import AgentRole
from crs_forge.models.guard_contracts import (
    AuditChainResponseModel,
    AuthorizeFileRequestModel,
    AuthorizeJsonRequestModel,
    CampaignResponseModel,
    CampaignSummaryModel,
    DecisionStatus,
    FenceCheckRequestModel,
    FenceCheckResponseModel,
    GuardDecisionResponseModel,
    HealthResponseModel,
    PatchBundleResponseModel,
    RunCampaignRequestModel,
)
from crs_forge.pipeline import (
    discover_workspace_targets,
    register_phase4_pipeline_tools,
    register_phase9_regression_tools,
)
from crs_forge.reporting import build_verified_patch_bundle
from crs_forge.storage import CampaignStore
from crs_forge.telemetry.structured_logger import StructuredLogger
from crs_forge.tools import PermissionAwareToolRegistry, ScopeBinding


def _load_trusted_keys_from_env() -> dict[str, str]:
    raw = os.environ.get("CRS_GUARD_TRUSTED_KEYS_JSON", "").strip()
    if not raw:
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("CRS_GUARD_TRUSTED_KEYS_JSON must be a JSON object mapping key_id -> spki_b64.")
    return {str(k): str(v) for k, v in parsed.items()}


def _extract_scope_exclusions(
    *,
    scope_file_path: Optional[str],
    raw_scope_json: Optional[str],
) -> list[str]:
    try:
        if raw_scope_json:
            parsed = json.loads(raw_scope_json)
        elif scope_file_path and Path(scope_file_path).is_file():
            parsed = json.loads(Path(scope_file_path).read_text(encoding="utf-8"))
        else:
            return []
        raw_ex = parsed.get("excluded_targets", [])
        return [str(x) for x in raw_ex] if isinstance(raw_ex, list) else []
    except Exception:
        return []


def _decision_to_response(result: GuardDecisionResult) -> JSONResponse:
    payload = GuardDecisionResponseModel(
        decision=DecisionStatus.ALLOW if result.is_allowed else DecisionStatus.DENY,
        is_allowed=result.is_allowed,
        deny_reason=result.deny_reason,
        policy_rule_id=result.policy_rule_id,
        required_approval_tier=result.required_approval_tier,
        effective_zone=result.effective_zone,
        scope_id=result.scope_id,
        audit_event_id=result.audit_event_id,
        audit_entry_hash=result.audit_entry_hash,
        explanation=result.explanation,
    )
    http_code = status.HTTP_200_OK if result.is_allowed else status.HTTP_403_FORBIDDEN
    return JSONResponse(status_code=http_code, content=payload.model_dump())


def create_app(
    audit_log_path: Optional[str | Path] = None,
    operational_log_path: Optional[str | Path] = None,
    trusted_public_keys: Optional[Mapping[str, str]] = None,
    dll_path: Optional[str | Path] = None,
    campaign_db_path: Optional[str | Path] = None,
) -> FastAPI:
    """Constructs the FastAPI application backed by a native C++ GuardClient instance."""
    resolved_audit_path = Path(
        audit_log_path or os.environ.get("CRS_GUARD_AUDIT_LOG", "logs/api_guard_audit.jsonl")
    )
    resolved_ops_path = Path(
        operational_log_path or os.environ.get("CRS_OPERATIONAL_LOG_PATH", "logs/python_ops.jsonl")
    )
    resolved_db_path = Path(
        campaign_db_path
        or os.environ.get("CRS_CAMPAIGN_DB_PATH")
        or (resolved_audit_path.parent / "campaigns.sqlite3")
    )
    resolved_keys = (
        dict(trusted_public_keys)
        if trusted_public_keys is not None
        else _load_trusted_keys_from_env()
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        logger = StructuredLogger(resolved_ops_path)
        store = CampaignStore(resolved_db_path)
        client: Optional[GuardClient] = None
        init_error = ""
        try:
            client = GuardClient(
                audit_log_path=resolved_audit_path,
                trusted_public_keys=resolved_keys,
                dll_path=dll_path,
            )
            logger.log_event(
                event_type="guard_bridge_initialized",
                details={"audit_log_path": str(resolved_audit_path)},
            )
        except GuardClientError as exc:
            init_error = str(exc)
            logger.log_event(
                event_type="guard_bridge_init_failed",
                level="ERROR",
                details={"error": init_error},
            )

        application.state.guard_client = client
        application.state.guard_init_error = init_error
        application.state.structured_logger = logger
        application.state.campaign_store = store
        try:
            yield
        finally:
            if client is not None:
                client.close()

    application = FastAPI(
        title="CRS-Forge Safety & Authorization API",
        version=__version__,
        lifespan=lifespan,
    )

    def _get_guard_client(req: Request) -> GuardClient:
        client: Optional[GuardClient] = getattr(req.app.state, "guard_client", None)
        if client is None:
            detail = getattr(req.app.state, "guard_init_error", "GuardClient not initialized.")
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Fail-closed: C++ Guard Layer unavailable ({detail})",
            )
        return client

    @application.get("/", response_class=HTMLResponse)
    @application.get("/console", response_class=HTMLResponse)
    def operator_console() -> HTMLResponse:
        return HTMLResponse(content=render_operator_console_html(), status_code=status.HTTP_200_OK)

    @application.get("/health", response_model=HealthResponseModel)
    def health_check(req: Request) -> JSONResponse:
        client: Optional[GuardClient] = getattr(req.app.state, "guard_client", None)
        if client is None:
            body = HealthResponseModel(
                status="degraded",
                service="crs-forge-api",
                version=__version__,
                guard_bridge_ready=False,
                audit_chain_valid=False,
            )
            return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=body.model_dump())

        chain = client.verify_audit_chain()
        healthy = chain.valid
        body = HealthResponseModel(
            status="ok" if healthy else "tampered",
            service="crs-forge-api",
            version=__version__,
            guard_bridge_ready=True,
            audit_chain_valid=chain.valid,
        )
        return JSONResponse(
            status_code=status.HTTP_200_OK if healthy else status.HTTP_503_SERVICE_UNAVAILABLE,
            content=body.model_dump(),
        )

    @application.post("/api/v1/authorize/file", response_model=GuardDecisionResponseModel)
    def authorize_file(payload: AuthorizeFileRequestModel, req: Request) -> JSONResponse:
        client = _get_guard_client(req)
        logger: StructuredLogger = req.app.state.structured_logger

        ffi_req = payload.request.to_ffi_dict()
        decision = client.authorize_from_scope_file(
            scope_file_path=payload.scope_file_path,
            request=ffi_req,
        )

        logger.log_event(
            event_type="guard_authorize_file",
            level="INFO" if decision.is_allowed else "WARNING",
            correlation_id=payload.request.correlation_id,
            details={
                "scope_file_path": payload.scope_file_path,
                "request": ffi_req,
                "decision": asdict(decision),
            },
        )
        return _decision_to_response(decision)

    @application.post("/api/v1/authorize/json", response_model=GuardDecisionResponseModel)
    def authorize_json(payload: AuthorizeJsonRequestModel, req: Request) -> JSONResponse:
        client = _get_guard_client(req)
        logger: StructuredLogger = req.app.state.structured_logger

        ffi_req = payload.request.to_ffi_dict()
        decision = client.authorize_from_scope_json(
            raw_scope_json=payload.raw_scope_json,
            request=ffi_req,
            current_epoch_seconds=payload.current_epoch_seconds,
        )

        logger.log_event(
            event_type="guard_authorize_json",
            level="INFO" if decision.is_allowed else "WARNING",
            correlation_id=payload.request.correlation_id,
            details={
                "request": ffi_req,
                "decision": asdict(decision),
            },
        )
        return _decision_to_response(decision)

    @application.get("/api/v1/audit/verify", response_model=AuditChainResponseModel)
    def verify_audit_chain(req: Request) -> JSONResponse:
        client = _get_guard_client(req)
        chain = client.verify_audit_chain()
        body = AuditChainResponseModel(valid=chain.valid, error_detail=chain.error_detail)
        return JSONResponse(
            status_code=status.HTTP_200_OK if chain.valid else status.HTTP_409_CONFLICT,
            content=body.model_dump(),
        )

    @application.post("/api/v1/llm/fence-check", response_model=FenceCheckResponseModel)
    def check_prompt_fence(payload: FenceCheckRequestModel) -> JSONResponse:
        fence = PromptInjectionFence()
        fenced = fence.build_analysis_prompt(
            file_path=payload.file_path,
            numbered_snippet=payload.numbered_snippet,
        )
        body = FenceCheckResponseModel(
            nonce=fenced.nonce,
            has_injection_signals=fenced.has_injection_signals,
            sanitized_escapes_count=fenced.sanitized_escapes_count,
            detected_patterns=[s.pattern_name for s in fenced.injection_signals],
            fenced_user_prompt=fenced.user_prompt,
        )
        return JSONResponse(status_code=status.HTTP_200_OK, content=body.model_dump())

    @application.post("/api/v1/campaigns/run", response_model=CampaignResponseModel)
    def run_defensive_campaign(payload: RunCampaignRequestModel, req: Request) -> JSONResponse:
        client = _get_guard_client(req)
        logger: StructuredLogger = req.app.state.structured_logger
        store: CampaignStore = req.app.state.campaign_store

        resolved_targets = list(payload.target_files)
        resolved_deps = list(payload.dependency_files)

        if payload.workspace_dir:
            exclusions = _extract_scope_exclusions(
                scope_file_path=payload.scope_file_path,
                raw_scope_json=payload.raw_scope_json,
            )
            try:
                discovered = discover_workspace_targets(
                    payload.workspace_dir,
                    excluded_targets=exclusions,
                )
            except FileNotFoundError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=str(exc),
                ) from exc
            for sf in discovered.source_files:
                if sf not in resolved_targets:
                    resolved_targets.append(sf)
            for df in discovered.dependency_files:
                if df not in resolved_deps:
                    resolved_deps.append(df)

        if not resolved_targets:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No eligible source files discovered in target_files or workspace_dir.",
            )

        scope = ScopeBinding(
            scope_file_path=payload.scope_file_path,
            raw_scope_json=payload.raw_scope_json,
            current_epoch_seconds=payload.current_epoch_seconds,
        )
        registry = PermissionAwareToolRegistry(client, logger)
        register_phase4_pipeline_tools(registry)
        register_phase9_regression_tools(registry)

        ast_findings: list[dict[str, Any]] = []
        dep_findings: list[dict[str, Any]] = []
        extra_rejections = 0

        for target in resolved_targets:
            scan_res = registry.invoke(
                tool_name="scan_ast_and_static",
                agent_id="agent-vuln-analyst-01",
                agent_role=AgentRole.VULN_ANALYST,
                operator_id=payload.operator_id,
                correlation_id=payload.correlation_id,
                trust_zone=payload.trust_zone,
                project_id=payload.project_id,
                target=target,
                arguments={"include_snippets": True},
                scope=scope,
            )
            if scan_res.executed:
                ast_findings.extend(scan_res.output.get("findings", []))
            else:
                extra_rejections += 1

        for dep_target in resolved_deps:
            dep_res = registry.invoke(
                tool_name="audit_dependencies",
                agent_id="agent-vuln-analyst-01",
                agent_role=AgentRole.VULN_ANALYST,
                operator_id=payload.operator_id,
                correlation_id=payload.correlation_id,
                trust_zone=payload.trust_zone,
                project_id=payload.project_id,
                target=dep_target,
                arguments={"manifest_format": "requirements.txt"},
                scope=scope,
            )
            if dep_res.executed:
                dep_findings.extend(dep_res.output.get("findings", []))
            else:
                extra_rejections += 1

        backend = build_reasoning_backend_from_mode(payload.reasoning_mode.value, logger=logger)
        orchestrator = MultiAgentOrchestrator(registry, logger, reasoning_backend=backend)
        try:
            orch_res = orchestrator.run_campaign(
                CampaignRequest(
                    correlation_id=payload.correlation_id,
                    operator_id=payload.operator_id,
                    trust_zone=payload.trust_zone,
                    project_id=payload.project_id,
                    target_files=resolved_targets,
                    scope=scope,
                    approval_token=payload.approval_token,
                )
            )
        except (LlmProviderError, LlmValidationError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Fail-closed LLM reasoning failure: {exc}",
            ) from exc

        serialized_patches = [p.model_dump(mode="json") for p in orch_res.staged_patches]
        regression_results: list[dict[str, Any]] = []
        regression_passed: Optional[bool] = None

        if payload.regression_test_paths and serialized_patches:
            all_passed = True
            for sp in serialized_patches:
                if not sp.get("verified"):
                    continue
                reg_res = registry.invoke(
                    tool_name="run_sandboxed_regression",
                    agent_id="agent-patch-verifier-01",
                    agent_role=AgentRole.PATCH_VERIFIER,
                    operator_id=payload.operator_id,
                    correlation_id=payload.correlation_id,
                    trust_zone=payload.trust_zone,
                    project_id=payload.project_id,
                    target=str(sp["target_file"]),
                    arguments={
                        "runner_kind": "pytest",
                        "unified_diff": str(sp["unified_diff"]),
                        "test_paths": list(payload.regression_test_paths),
                    },
                    scope=scope,
                )
                if reg_res.executed:
                    regression_results.append(reg_res.output)
                    if not reg_res.output.get("passed", False):
                        all_passed = False
                        sp["verified"] = False
                else:
                    extra_rejections += 1
                    all_passed = False
                    sp["verified"] = False
            regression_passed = all_passed if regression_results else False

        verified_count = sum(1 for sp in serialized_patches if sp.get("verified"))
        combined_findings = ast_findings + dep_findings
        total_rejections = len(orch_res.guard_rejections) + extra_rejections
        chain_ok = client.verify_audit_chain().valid

        store.save_campaign(
            correlation_id=payload.correlation_id,
            operator_id=payload.operator_id,
            project_id=payload.project_id,
            trust_zone=payload.trust_zone.value,
            status=orch_res.status,
            safety_audit_passed=orch_res.safety_audit_passed,
            audit_chain_valid=chain_ok,
            ast_findings_count=len(ast_findings),
            dependency_findings_count=len(dep_findings),
            orchestrator_findings_count=len(orch_res.findings),
            validated_findings_count=len(orch_res.validated_finding_ids),
            staged_patches_count=len(serialized_patches),
            verified_patches_count=verified_count,
            guard_rejections_count=total_rejections,
            findings=combined_findings,
            staged_patches=serialized_patches,
        )

        response_body = CampaignResponseModel(
            correlation_id=payload.correlation_id,
            status=orch_res.status,
            safety_audit_passed=orch_res.safety_audit_passed,
            ast_findings_count=len(ast_findings),
            dependency_findings_count=len(dep_findings),
            orchestrator_findings_count=len(orch_res.findings),
            validated_findings_count=len(orch_res.validated_finding_ids),
            staged_patches_count=len(serialized_patches),
            verified_patches_count=verified_count,
            guard_rejections_count=total_rejections,
            regression_passed=regression_passed,
            regression_results=regression_results,
            findings=combined_findings,
            staged_patches=serialized_patches,
        )
        http_code = (
            status.HTTP_403_FORBIDDEN
            if orch_res.status == "DENIED_BY_GUARD"
            else status.HTTP_200_OK
        )
        return JSONResponse(status_code=http_code, content=response_body.model_dump())

    @application.get("/api/v1/campaigns", response_model=list[CampaignSummaryModel])
    def list_campaigns(req: Request, limit: int = 50) -> JSONResponse:
        store: CampaignStore = req.app.state.campaign_store
        records = store.list_campaigns(limit=limit)
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content=[r.to_summary_dict() for r in records],
        )

    @application.get("/api/v1/campaigns/{correlation_id}", response_model=CampaignResponseModel)
    def get_campaign_detail(correlation_id: str, req: Request) -> JSONResponse:
        store: CampaignStore = req.app.state.campaign_store
        rec = store.get_campaign(correlation_id)
        if rec is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Campaign '{correlation_id}' not found.",
            )
        body = CampaignResponseModel(
            correlation_id=rec.correlation_id,
            status=rec.status,
            safety_audit_passed=rec.safety_audit_passed,
            ast_findings_count=rec.ast_findings_count,
            dependency_findings_count=rec.dependency_findings_count,
            orchestrator_findings_count=rec.orchestrator_findings_count,
            validated_findings_count=rec.validated_findings_count,
            staged_patches_count=rec.staged_patches_count,
            verified_patches_count=rec.verified_patches_count,
            guard_rejections_count=rec.guard_rejections_count,
            findings=rec.findings,
            staged_patches=rec.staged_patches,
        )
        return JSONResponse(status_code=status.HTTP_200_OK, content=body.model_dump())

    @application.get("/api/v1/campaigns/{correlation_id}/sarif")
    def get_campaign_sarif(correlation_id: str, req: Request) -> JSONResponse:
        store: CampaignStore = req.app.state.campaign_store
        rec = store.get_campaign(correlation_id)
        if rec is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Campaign '{correlation_id}' not found.",
            )
        return JSONResponse(status_code=status.HTTP_200_OK, content=rec.to_sarif())

    @application.get("/api/v1/campaigns/{correlation_id}/patches", response_model=PatchBundleResponseModel)
    def get_campaign_patches(correlation_id: str, req: Request) -> JSONResponse:
        store: CampaignStore = req.app.state.campaign_store
        rec = store.get_campaign(correlation_id)
        if rec is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Campaign '{correlation_id}' not found.",
            )
        bundle = build_verified_patch_bundle(
            correlation_id=rec.correlation_id,
            project_id=rec.project_id,
            operator_id=rec.operator_id,
            staged_patches=rec.staged_patches,
            findings=rec.findings,
        )
        return JSONResponse(status_code=status.HTTP_200_OK, content=bundle.to_dict())

    return application


app = create_app()
