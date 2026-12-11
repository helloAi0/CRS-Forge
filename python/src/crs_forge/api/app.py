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
from pydantic import BaseModel, Field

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
    TrustZone,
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


# ---------------------------------------------------------------------------
# Phase 10 — HITL patch application & release attestation request models
# ---------------------------------------------------------------------------


class PatchApplyRequest(BaseModel):
    """Request body for POST /api/v1/patches/apply (human-confirmed)."""

    correlation_id: str
    operator_id: str
    trust_zone: TrustZone = TrustZone.ZONE_0_DEFENSIVE_DEV
    project_id: str
    raw_scope_json: str
    current_epoch_seconds: int
    approval_token: str
    approval_reference: str = "API-HITL-APPROVAL"
    human_confirmed: bool = False
    campaign_id: str
    patches: list[dict[str, Any]] = Field(default_factory=list)
    signing_key_id: str
    signing_private_key_pem: str


class AttestationVerifyRequest(BaseModel):
    """Request body for POST /api/v1/attestations/verify."""

    attestation: dict[str, Any]
    verify_disk_hashes: bool = True
    trusted_keys: Optional[dict[str, str]] = None


# ---------------------------------------------------------------------------
# Phase 11 — Release verification & Guard-mediated rollback request models
# ---------------------------------------------------------------------------


class ReleaseVerifyRequest(BaseModel):
    """Request body for POST /api/v1/releases/verify.

    ``attestation_or_bundle`` may be either a raw signed release-attestation.json
    or a full Phase 11 release bundle containing an ``attestation`` key.
    """

    attestation_or_bundle: dict[str, Any]
    verify_disk_hashes: bool = True
    verify_backups: bool = True
    trusted_keys: Optional[dict[str, str]] = None


class PatchRollbackRequest(BaseModel):
    """Request body for POST /api/v1/patches/rollback (human-confirmed)."""

    correlation_id: str
    operator_id: str
    trust_zone: TrustZone = TrustZone.ZONE_0_DEFENSIVE_DEV
    project_id: str
    raw_scope_json: str
    current_epoch_seconds: int
    approval_token: str
    approval_reference: str = "API-ROLLBACK-APPROVAL"
    human_confirmed: bool = False
    force: bool = False
    attestation: dict[str, Any]
    signing_key_id: str
    signing_private_key_pem: str


# ---------------------------------------------------------------------------
# Phase 12/13 — Scope governance & CI/CD security gate request models
# ---------------------------------------------------------------------------


class ScopeInspectRequest(BaseModel):
    """Request body for POST /api/v1/governance/inspect-scope."""

    raw_scope_json: str
    operator_id: str = "governance-auditor@crs-forge.local"
    approval_token: Optional[str] = None
    eval_epoch_seconds: Optional[int] = None
    warn_within_hours: int = 72


class CiGateRequest(BaseModel):
    """Request body for POST /api/v1/ci/gate.

    Runs a scoped defensive campaign end-to-end and evaluates the CI security
    gate against its outcome in a single call. Persists the campaign into the
    SQLite ledger so it is queryable via /api/v1/campaigns.
    """

    correlation_id: str
    operator_id: str
    trust_zone: TrustZone = TrustZone.ZONE_0_DEFENSIVE_DEV
    project_id: str
    target_files: list[str]
    raw_scope_json: str
    current_epoch_seconds: int
    approval_token: Optional[str] = None
    fail_on_severity: str = "HIGH"
    require_verified_patches: bool = True


# ---------------------------------------------------------------------------
# Phase 15 — Evidence verification & GitLab CI emitter request models
# ---------------------------------------------------------------------------


class VerifyEvidenceRequest(BaseModel):
    """Request body for POST /api/v1/governance/verify-evidence."""

    evidence_pack: dict[str, Any]


class GitLabWorkflowRequest(BaseModel):
    """Request body for POST /api/v1/ci/gitlab-workflow."""

    project_id: str
    workspace_dir: str = "."
    fail_on_severity: str = "HIGH"


# ---------------------------------------------------------------------------
# Phase 16 — Policy-as-code, integrity watchdog & dashboard request models
# ---------------------------------------------------------------------------


class PolicyCheckRequest(BaseModel):
    """Request body for POST /api/v1/governance/policy-check."""

    policy_doc: dict[str, Any]
    raw_scope_json: Optional[str] = None


class VerifyIntegrityRequest(BaseModel):
    """Request body for POST /api/v1/governance/verify-integrity."""

    baseline_doc: dict[str, Any]
    allow_audit_log_growth: bool = True


# ---------------------------------------------------------------------------
# Phase 17 — SIEM export, airgap verification & scope renewal request models
# ---------------------------------------------------------------------------


class VerifyAirgapRequest(BaseModel):
    """Request body for POST /api/v1/governance/verify-airgap."""

    bundle_zip_path: str


class ProposeScopeRenewalRequest(BaseModel):
    """Request body for POST /api/v1/governance/propose-renewal."""

    raw_scope_json: str
    new_scope_id: Optional[str] = None
    ttl_days: int = 30
    eval_epoch_seconds: Optional[int] = None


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


def _campaign_record_to_dict(record: Any) -> dict[str, Any]:
    """Normalizes a CampaignRecord object (or raw dict) into a plain dict for gate logic."""
    if isinstance(record, dict):
        return dict(record)
    return {
        "status": getattr(record, "status", "UNKNOWN"),
        "safety_audit_passed": getattr(record, "safety_audit_passed", False),
        "audit_chain_valid": getattr(record, "audit_chain_valid", False),
        "findings": getattr(record, "findings", []) or [],
        "staged_patches_count": getattr(record, "staged_patches_count", 0),
        "verified_patches_count": getattr(record, "verified_patches_count", 0),
    }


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
    resolved_backup_dir = resolved_audit_path.parent / "patch_backups"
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
        application.state.trusted_public_keys = dict(resolved_keys)
        application.state.patch_backup_dir = resolved_backup_dir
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

        verified_ids = set(getattr(orch_res, "verified_patch_ids", []))
        serialized_patches = [
            {**p.model_dump(mode="json"), "verified": (p.proposal_id in verified_ids)}
            for p in orch_res.staged_patches
        ]
        regression_results: list[dict[str, Any]] = []
        regression_passed: Optional[bool] = None

        if payload.regression_test_paths and serialized_patches:
            all_passed = True
            for sp in serialized_patches:
                reg_res = registry.invoke(
                    tool_name="run_sandboxed_regression",
                    agent_id="agent-patch-verifier-01",
                    agent_role=AgentRole.REGRESSION_VERIFIER,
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
                    approval_token=payload.approval_token,
                )
                _executed = bool(getattr(reg_res, "executed", False))
                _passed = _executed and bool((reg_res.output or {}).get("passed", False))
                if _executed and reg_res.output is not None:
                    regression_results.append(reg_res.output)
                else:
                    extra_rejections += 1
                sp["verified"] = _passed
                if not _passed:
                    all_passed = False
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

    # ------------------------------------------------------------------
    # Phase 10 — Human-in-the-loop patch application & attestation verify
    # ------------------------------------------------------------------

    @application.post("/api/v1/patches/apply")
    def apply_verified_patches_endpoint(payload: PatchApplyRequest, req: Request) -> JSONResponse:
        """Apply a bundle of Guard-verified patches after explicit HITL confirmation."""
        from crs_forge.pipeline.patch_applier import (
            PatchApplyResult,
            register_phase10_apply_tools,
            sign_release_attestation,
        )

        if not payload.human_confirmed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="human_confirmed=True is required to apply patches.",
            )
        if not payload.patches:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="patches[] must contain at least one patch entry.",
            )

        try:
            scope_obj = json.loads(payload.raw_scope_json)
        except json.JSONDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"raw_scope_json is not valid JSON: {exc}",
            ) from exc

        client = _get_guard_client(req)
        logger: StructuredLogger = req.app.state.structured_logger
        backup_root: Path = getattr(req.app.state, "patch_backup_dir", resolved_backup_dir)
        backup_root.mkdir(parents=True, exist_ok=True)

        registry = PermissionAwareToolRegistry(client, logger)
        register_phase10_apply_tools(registry, backup_root=backup_root)

        applied_results: list[PatchApplyResult] = []
        for idx, entry in enumerate(payload.patches):
            target = entry.get("target_file")
            unified_diff = entry.get("unified_diff")
            if not target or not unified_diff:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"patches[{idx}] is missing required 'target_file' and/or 'unified_diff'.",
                )

            inv = registry.invoke(
                tool_name="apply_verified_patch",
                agent_id="api-patch-applier-01",
                agent_role=AgentRole.PATCH_ENGINEER,
                operator_id=payload.operator_id,
                correlation_id=payload.correlation_id,
                trust_zone=payload.trust_zone,
                project_id=payload.project_id,
                target=str(target),
                arguments={
                    "human_confirmed": True,
                    "unified_diff": str(unified_diff),
                    "base_file_sha256": entry.get("base_file_sha256"),
                    "require_regression_pass": True,
                    "regression_passed": bool(
                        entry.get("regression_passed", entry.get("verified", False))
                    ),
                    "campaign_id": payload.campaign_id,
                },
                scope=ScopeBinding(
                    raw_scope_json=payload.raw_scope_json,
                    current_epoch_seconds=payload.current_epoch_seconds,
                ),
            )
            if not inv.allowed or inv.output is None:
                logger.log_event(
                    event_type="patch_apply_denied",
                    level="WARNING",
                    correlation_id=payload.correlation_id,
                    details={
                        "target_file": str(target),
                        "deny_reason": inv.deny_reason,
                    },
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Guard denied patch application for '{target}': {inv.deny_reason}",
                )
            applied_results.append(PatchApplyResult(**inv.output))

        try:
            attestation = sign_release_attestation(
                campaign_id=payload.campaign_id,
                correlation_id=payload.correlation_id,
                scope_id=str(scope_obj["scope_id"]),
                project_id=payload.project_id,
                trust_zone=payload.trust_zone.value,
                operator_id=payload.operator_id,
                approval_reference=payload.approval_reference,
                approval_token=payload.approval_token,
                applied_patches=applied_results,
                audit_log_path=resolved_audit_path,
                key_id=payload.signing_key_id,
                private_key_pem=payload.signing_private_key_pem.encode("utf-8"),
            )
        except KeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"raw_scope_json missing required field: {exc}",
            ) from exc

        # Phase 12: persist lifecycle transition in the attestation ledger.
        from crs_forge.pipeline.attestation_ledger import AttestationStore

        AttestationStore(resolved_db_path).record_release_attestation(attestation)

        logger.log_event(
            event_type="patch_apply_attested",
            level="INFO",
            correlation_id=payload.correlation_id,
            details={
                "applied_count": len(applied_results),
                "attestation_id": attestation.get("attestation_id"),
                "campaign_id": payload.campaign_id,
            },
        )

        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "APPLIED_AND_ATTESTED",
                "applied_count": len(applied_results),
                "attestation_id": attestation.get("attestation_id"),
                "attestation": attestation,
            },
        )

    @application.post("/api/v1/attestations/verify")
    def verify_attestation_endpoint(payload: AttestationVerifyRequest, req: Request) -> JSONResponse:
        """Verify an ECDSA-signed release attestation (optionally against on-disk hashes)."""
        from crs_forge.pipeline.patch_applier import verify_release_attestation

        trusted_keys = (
            payload.trusted_keys
            if payload.trusted_keys is not None
            else getattr(req.app.state, "trusted_public_keys", resolved_keys)
        )
        if not trusted_keys:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="No trusted keys configured and none supplied in the request body.",
            )

        ok, detail = verify_release_attestation(
            payload.attestation,
            trusted_keys,
            verify_disk_hashes=payload.verify_disk_hashes,
        )

        return JSONResponse(
            status_code=status.HTTP_200_OK if ok else status.HTTP_409_CONFLICT,
            content={
                "valid": ok,
                "detail": detail,
                "attestation_id": payload.attestation.get("attestation_id"),
            },
        )

    # ------------------------------------------------------------------
    # Phase 11 — Release bundle verification & Guard-mediated rollback
    # ------------------------------------------------------------------

    @application.post("/api/v1/releases/verify")
    def verify_release_endpoint(payload: ReleaseVerifyRequest, req: Request) -> JSONResponse:
        """Full Phase 11 verification: signature, disk hashes, backup pre-images, audit anchor."""
        from crs_forge.pipeline.patch_applier import verify_release_bundle_and_audit

        doc = payload.attestation_or_bundle
        attestation = (
            doc["attestation"]
            if "attestation" in doc and "signature" not in doc
            else doc
        )

        trusted_keys = (
            payload.trusted_keys
            if payload.trusted_keys is not None
            else getattr(req.app.state, "trusted_public_keys", resolved_keys)
        )
        if not trusted_keys:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="No trusted keys configured and none supplied in the request body.",
            )

        ok, checks = verify_release_bundle_and_audit(
            attestation,
            trusted_keys,
            audit_log_path=resolved_audit_path,
            verify_disk_hashes=payload.verify_disk_hashes,
            verify_backups=payload.verify_backups,
        )

        logger: StructuredLogger = req.app.state.structured_logger
        logger.log_event(
            event_type="release_verify",
            level="INFO" if ok else "WARNING",
            details={
                "attestation_id": attestation.get("attestation_id"),
                "valid": ok,
                "checks": checks,
            },
        )

        return JSONResponse(
            status_code=status.HTTP_200_OK if ok else status.HTTP_409_CONFLICT,
            content={
                "valid": ok,
                "attestation_id": attestation.get("attestation_id"),
                "checks": checks,
            },
        )

    @application.post("/api/v1/patches/rollback")
    def rollback_patches_endpoint(payload: PatchRollbackRequest, req: Request) -> JSONResponse:
        """Roll back attested patches to verified pre-image backups under Guard PATCH_APPLY policy."""
        from crs_forge.pipeline.patch_applier import (
            PatchRollbackResult,
            register_phase11_rollback_tools,
            sign_rollback_attestation,
            verify_release_attestation,
        )

        if not payload.human_confirmed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="human_confirmed=True is required for rollback.",
            )

        client = _get_guard_client(req)
        logger: StructuredLogger = req.app.state.structured_logger

        trusted_keys = getattr(req.app.state, "trusted_public_keys", resolved_keys)
        if not trusted_keys:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="No trusted keys configured; cannot verify attestation before rollback.",
            )

        sig_ok, sig_msg = verify_release_attestation(
            payload.attestation,
            trusted_keys,
            verify_disk_hashes=False,
        )
        if not sig_ok:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=sig_msg)

        scope = ScopeBinding(
            raw_scope_json=payload.raw_scope_json,
            current_epoch_seconds=payload.current_epoch_seconds,
        )
        registry = PermissionAwareToolRegistry(client, logger)
        register_phase11_rollback_tools(registry)

        results: list[PatchRollbackResult] = []
        for entry in payload.attestation.get("patch_manifest", []):
            inv = registry.invoke(
                tool_name="rollback_attested_patch",
                agent_id="api-patch-rollback-01",
                agent_role=AgentRole.PATCH_ENGINEER,
                operator_id=payload.operator_id,
                correlation_id=payload.correlation_id,
                trust_zone=payload.trust_zone,
                project_id=payload.project_id,
                target=str(entry["target_file"]),
                arguments={
                    "human_confirmed": True,
                    "backup_file": str(entry["backup_file"]),
                    "patched_file_sha256": str(entry["patched_file_sha256"]),
                    "base_file_sha256": str(entry["base_file_sha256"]),
                    "force": payload.force,
                },
                scope=scope,
                approval_token=payload.approval_token,
            )
            if not getattr(inv, "executed", False) or inv.output is None:
                logger.log_event(
                    event_type="patch_rollback_denied",
                    level="WARNING",
                    correlation_id=payload.correlation_id,
                    details={
                        "target_file": str(entry["target_file"]),
                        "deny_reason": getattr(inv, "deny_reason", "denied"),
                    },
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=(
                        f"Guard denied rollback for '{entry['target_file']}': "
                        f"{getattr(inv, 'deny_reason', 'denied')}"
                    ),
                )
            results.append(PatchRollbackResult(**inv.output))

        rollback_att = sign_rollback_attestation(
            original_attestation=payload.attestation,
            rollback_results=results,
            operator_id=payload.operator_id,
            approval_reference=payload.approval_reference,
            approval_token=payload.approval_token,
            audit_log_path=resolved_audit_path,
            key_id=payload.signing_key_id,
            private_key_pem=payload.signing_private_key_pem.encode("utf-8"),
        )

        # Phase 12: persist lifecycle transition in the attestation ledger.
        from crs_forge.pipeline.attestation_ledger import AttestationStore

        AttestationStore(resolved_db_path).mark_attestation_rolled_back(
            attestation_id=str(payload.attestation["attestation_id"]),
            rollback_attestation=rollback_att,
        )

        logger.log_event(
            event_type="patch_rollback_attested",
            level="INFO",
            correlation_id=payload.correlation_id,
            details={
                "rolled_back_count": len(results),
                "rollback_id": rollback_att.get("rollback_id"),
            },
        )

        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "ROLLED_BACK_AND_ATTESTED",
                "rolled_back_count": len(results),
                "rollback_id": rollback_att.get("rollback_id"),
                "rollback_attestation": rollback_att,
            },
        )

    # ------------------------------------------------------------------
    # Phase 12 — Release lifecycle ledger
    # ------------------------------------------------------------------

    @application.get("/api/v1/releases")
    def list_releases_endpoint(
        project_id: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
    ) -> JSONResponse:
        """List attested releases and rollback status from the SQLite lifecycle ledger."""
        from crs_forge.pipeline.attestation_ledger import AttestationStore

        ledger = AttestationStore(resolved_db_path)
        releases = ledger.list_attestations(
            project_id=project_id,
            status=status,
            limit=limit,
        )
        return JSONResponse(
            status_code=200,
            content={"count": len(releases), "releases": releases},
        )

    @application.get("/api/v1/releases/{attestation_id}")
    def get_release_endpoint(attestation_id: str) -> JSONResponse:
        """Fetch a single attested release record (including rollback status) by ID."""
        from crs_forge.pipeline.attestation_ledger import AttestationStore

        ledger = AttestationStore(resolved_db_path)
        record = ledger.get_attestation(attestation_id)
        if record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Attestation {attestation_id!r} not found.",
            )
        return JSONResponse(status_code=200, content=record)

    # ------------------------------------------------------------------
    # Phase 13 — Scope governance audit & CI/CD security gate
    # ------------------------------------------------------------------

    @application.post("/api/v1/governance/inspect-scope")
    def inspect_scope_endpoint(payload: ScopeInspectRequest) -> dict[str, Any]:
        """Audit a signed scope via the C++ Guard for signature, TTL, and exclusions."""
        from crs_forge.pipeline.governance import inspect_signed_scope

        report = inspect_signed_scope(
            raw_scope_json=payload.raw_scope_json,
            trusted_public_keys=resolved_keys,
            audit_log_path=resolved_audit_path,
            operator_id=payload.operator_id,
            approval_token=payload.approval_token,
            eval_epoch_seconds=payload.eval_epoch_seconds,
            warn_within_hours=payload.warn_within_hours,
        )
        return report.to_dict()

    @application.post("/api/v1/ci/gate")
    def ci_gate_endpoint(payload: CiGateRequest, req: Request) -> dict[str, Any]:
        """Run a scoped campaign and enforce the CI security gate on the outcome."""
        from crs_forge.pipeline.attestation_ledger import evaluate_ci_gate

        client = _get_guard_client(req)
        logger: StructuredLogger = req.app.state.structured_logger
        store: CampaignStore = req.app.state.campaign_store

        scope = ScopeBinding(
            raw_scope_json=payload.raw_scope_json,
            current_epoch_seconds=payload.current_epoch_seconds,
        )
        registry = PermissionAwareToolRegistry(client, logger)
        register_phase4_pipeline_tools(registry)
        register_phase9_regression_tools(registry)

        orchestrator = MultiAgentOrchestrator(registry, logger)
        orch_res = orchestrator.run_campaign(
            CampaignRequest(
                correlation_id=payload.correlation_id,
                operator_id=payload.operator_id,
                trust_zone=payload.trust_zone,
                project_id=payload.project_id,
                target_files=payload.target_files,
                scope=scope,
                approval_token=payload.approval_token,
            )
        )
        chain_ok = client.verify_audit_chain().valid

        verified_ids = set(getattr(orch_res, "verified_patch_ids", []))
        serialized_patches = [
            {**p.model_dump(mode="json"), "verified": (p.proposal_id in verified_ids)}
            for p in orch_res.staged_patches
        ]
        serialized_findings = [f.model_dump(mode="json") for f in orch_res.findings]
        verified_count = sum(1 for sp in serialized_patches if sp.get("verified"))

        store.save_campaign(
            correlation_id=payload.correlation_id,
            operator_id=payload.operator_id,
            project_id=payload.project_id,
            trust_zone=payload.trust_zone.value,
            status=orch_res.status,
            safety_audit_passed=orch_res.safety_audit_passed,
            audit_chain_valid=chain_ok,
            ast_findings_count=0,
            dependency_findings_count=0,
            orchestrator_findings_count=len(serialized_findings),
            validated_findings_count=len(orch_res.validated_finding_ids),
            staged_patches_count=len(serialized_patches),
            verified_patches_count=verified_count,
            guard_rejections_count=len(orch_res.guard_rejections),
            findings=serialized_findings,
            staged_patches=serialized_patches,
        )

        verdict = evaluate_ci_gate(
            correlation_id=payload.correlation_id,
            campaign_status=orch_res.status,
            safety_audit_passed=orch_res.safety_audit_passed,
            audit_chain_valid=chain_ok,
            findings=serialized_findings,
            staged_patches_count=len(serialized_patches),
            verified_patches_count=verified_count,
            regression_passed=None,
            fail_on_severity=payload.fail_on_severity,
            require_verified_patches=payload.require_verified_patches,
        )
        return verdict.to_dict()

    # ------------------------------------------------------------------
    # Phase 14 — Keyring & compliance posture
    # ------------------------------------------------------------------

    @application.get("/api/v1/governance/keyring")
    def get_governance_keyring() -> JSONResponse:
        """Return the set of currently trusted signing key ids."""
        keys = resolved_keys
        return JSONResponse(
            status_code=200,
            content={
                "active_key_count": len(keys),
                "active_key_ids": sorted(keys.keys()),
            },
        )

    @application.get("/api/v1/governance/posture")
    def get_governance_posture() -> JSONResponse:
        """Generate a compliance posture report across Guard, scopes, keyring, and releases."""
        from crs_forge.pipeline.keyring_governance import generate_compliance_posture_report

        report = generate_compliance_posture_report(
            trusted_public_keys=resolved_keys,
            audit_log_path=resolved_audit_path,
            db_path=resolved_db_path,
            policy_path=None,
        )
        return JSONResponse(status_code=200, content=report.to_dict())

    # ------------------------------------------------------------------
    # Phase 15 — Evidence verification & GitLab CI emitter
    # ------------------------------------------------------------------

    @application.post("/api/v1/governance/verify-evidence")
    def verify_evidence_endpoint(payload: VerifyEvidenceRequest) -> dict[str, Any]:
        """Verify the ECDSA P-256 signature of a signed compliance evidence bundle."""
        from crs_forge.pipeline.evidence_and_batch import verify_signed_evidence_pack

        res = verify_signed_evidence_pack(
            evidence_doc=payload.evidence_pack,
            trusted_public_keys=resolved_keys,
        )
        return res.to_dict()

    @application.post("/api/v1/ci/gitlab-workflow")
    def gitlab_workflow_endpoint(payload: GitLabWorkflowRequest) -> dict[str, Any]:
        """Render a hardened .gitlab-ci.yml pipeline wired to the crs-forge ci-gate subcommand."""
        from crs_forge.pipeline.evidence_and_batch import render_gitlab_ci_workflow

        yml = render_gitlab_ci_workflow(
            project_id=payload.project_id,
            workspace_dir=payload.workspace_dir,
            fail_on_severity=payload.fail_on_severity,
        )
        return {
            "project_id": payload.project_id,
            "gitlab_ci_yaml": yml,
        }

    # ------------------------------------------------------------------
    # Phase 16 — Policy-as-code, integrity watchdog & HTML dashboard
    # ------------------------------------------------------------------

    @application.post("/api/v1/governance/policy-check")
    def policy_check_endpoint(payload: PolicyCheckRequest) -> dict[str, Any]:
        """Evaluate a declarative JSON compliance policy against Guard posture."""
        from crs_forge.pipeline.keyring_governance import generate_compliance_posture_report
        from crs_forge.pipeline.policy_and_watchdog import evaluate_policy_as_code

        posture = generate_compliance_posture_report(
            trusted_public_keys=resolved_keys,
            audit_log_path=resolved_audit_path,
            db_path=resolved_db_path,
            raw_scope_json=payload.raw_scope_json,
            policy_path=None,
        )
        verdict = evaluate_policy_as_code(
            policy_doc=payload.policy_doc,
            posture=posture,
            raw_scope_json=payload.raw_scope_json,
        )
        return verdict.to_dict()

    @application.post("/api/v1/governance/verify-integrity")
    def verify_integrity_endpoint(payload: VerifyIntegrityRequest) -> dict[str, Any]:
        """Verify live file digests and Guard audit chain integrity against a baseline manifest."""
        from crs_forge.pipeline.policy_and_watchdog import verify_integrity_baseline

        res = verify_integrity_baseline(
            baseline_doc=payload.baseline_doc,
            allow_audit_log_growth=payload.allow_audit_log_growth,
        )
        return res.to_dict()

    @application.get("/api/v1/governance/dashboard", response_class=HTMLResponse)
    def get_governance_dashboard() -> HTMLResponse:
        """Render the executive security posture and governance HTML dashboard."""
        from crs_forge.pipeline.keyring_governance import generate_compliance_posture_report
        from crs_forge.pipeline.policy_and_watchdog import render_executive_dashboard_html

        posture = generate_compliance_posture_report(
            trusted_public_keys=resolved_keys,
            audit_log_path=resolved_audit_path,
            db_path=resolved_db_path,
            policy_path=None,
        )
        return HTMLResponse(content=render_executive_dashboard_html(posture))

    # ------------------------------------------------------------------
    # Phase 17 — SIEM export, airgap verification & scope renewal
    # ------------------------------------------------------------------

    @application.get("/api/v1/audit/siem")
    def export_audit_siem_endpoint(
        format: str = "cef",
        since_index: int = 0,
    ) -> dict[str, Any]:
        """Verify the C++ Guard audit chain and export entries in CEF or ECS NDJSON format."""
        from crs_forge.pipeline.airgap_and_siem import export_audit_to_siem

        try:
            return export_audit_to_siem(
                audit_log_path=resolved_audit_path,
                trusted_public_keys=resolved_keys,
                output_format=format,
                since_index=since_index,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/api/v1/governance/verify-airgap")
    def verify_airgap_endpoint(payload: VerifyAirgapRequest) -> dict[str, Any]:
        """Offline verify an air-gapped .zip transfer bundle against SHA-256 manifest and ECDSA signatures."""
        from crs_forge.pipeline.airgap_and_siem import verify_airgap_bundle

        res = verify_airgap_bundle(bundle_zip_path=payload.bundle_zip_path)
        return res.to_dict()

    @application.post("/api/v1/governance/propose-renewal")
    def propose_scope_renewal_endpoint(payload: ProposeScopeRenewalRequest) -> dict[str, Any]:
        """Validate an active signed scope and generate a hardened least-privilege renewal proposal."""
        from crs_forge.pipeline.airgap_and_siem import build_scope_renewal_proposal

        try:
            return build_scope_renewal_proposal(
                raw_scope_json=payload.raw_scope_json,
                trusted_public_keys=resolved_keys,
                audit_log_path=resolved_audit_path,
                new_scope_id=payload.new_scope_id,
                ttl_days=payload.ttl_days,
                eval_epoch_seconds=payload.eval_epoch_seconds,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return application


app = create_app()