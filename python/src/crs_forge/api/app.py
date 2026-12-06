"""FastAPI REST boundary wiring validated Python requests to the C++ Guard Layer."""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import AsyncIterator, Mapping, Optional

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse

from crs_forge import __version__
from crs_forge.bridge.guard_client import GuardClient, GuardClientError, GuardDecisionResult
from crs_forge.models.guard_contracts import (
    AuditChainResponseModel,
    AuthorizeFileRequestModel,
    AuthorizeJsonRequestModel,
    DecisionStatus,
    GuardDecisionResponseModel,
    HealthResponseModel,
)
from crs_forge.telemetry.structured_logger import StructuredLogger


def _load_trusted_keys_from_env() -> dict[str, str]:
    raw = os.environ.get("CRS_GUARD_TRUSTED_KEYS_JSON", "").strip()
    if not raw:
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("CRS_GUARD_TRUSTED_KEYS_JSON must be a JSON object mapping key_id -> spki_b64.")
    return {str(k): str(v) for k, v in parsed.items()}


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
) -> FastAPI:
    """Constructs the FastAPI application backed by a native C++ GuardClient instance."""
    resolved_audit_path = Path(
        audit_log_path or os.environ.get("CRS_GUARD_AUDIT_LOG", "logs/api_guard_audit.jsonl")
    )
    resolved_ops_path = Path(
        operational_log_path or os.environ.get("CRS_OPERATIONAL_LOG_PATH", "logs/python_ops.jsonl")
    )
    resolved_keys = (
        dict(trusted_public_keys)
        if trusted_public_keys is not None
        else _load_trusted_keys_from_env()
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        logger = StructuredLogger(resolved_ops_path)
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

    return application


app = create_app()
