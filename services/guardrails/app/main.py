"""FastAPI Guardrails Inspection Service (Security Plane)."""

from __future__ import annotations

import hmac
import json
import logging
import sys
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.config import Settings
from app.file_inspector import FileGuardrailsInspector
from app.orchestrator import GuardrailsOrchestrator, PayloadTooLargeError
from app.scanners.custom_rules_scanner import CustomRulesScanner
from app.scanners.encoded_scanner import EncodedPayloadScanner
from app.scanners.injection_scanner import PromptInjectionScanner
from app.scanners.pii_scanner import PIIScanner
from app.scanners.secret_scanner import SecretScanner
from app.schemas import (
    ErrorDetail,
    FileInspectRequest,
    FileInspectResponse,
    HealthStatus,
    InspectRequest,
    InspectResponse,
    InternalError,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("guardrails")


def _log_metadata(event: str, **fields: object) -> None:
    """Emit structured JSON metadata only; never log raw prompt or response text."""
    logger.info(json.dumps({"event": event, **fields}, separators=(",", ":")))


def _verify_internal_auth(authorization: str | None, expected_token: str) -> bool:
    if not authorization:
        return False
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    token = parts[1].strip()
    if not token:
        return False
    return hmac.compare_digest(token, expected_token)


def create_app(
    settings: Settings | None = None,
    orchestrator: GuardrailsOrchestrator | None = None,
) -> FastAPI:
    cfg = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if not getattr(app.state, "orchestrator", None):
            app.state.orchestrator = orchestrator or GuardrailsOrchestrator(
                scanners=[
                    SecretScanner(),
                    PIIScanner(),
                    PromptInjectionScanner(),
                    CustomRulesScanner(),
                    EncodedPayloadScanner(),
                ],
                max_total_chars=cfg.max_total_chars,
                max_segments=cfg.max_segments,
            )
        if not getattr(app.state, "file_inspector", None):
            app.state.file_inspector = FileGuardrailsInspector(app.state.orchestrator)
        app.state.settings = cfg
        yield

    app = FastAPI(title="Guardrails Internal Inspection API", version="1.0.0", lifespan=lifespan)
    if orchestrator is not None:
        app.state.orchestrator = orchestrator
    else:
        app.state.orchestrator = GuardrailsOrchestrator(
            scanners=[
                SecretScanner(),
                PIIScanner(),
                PromptInjectionScanner(),
                CustomRulesScanner(),
                EncodedPayloadScanner(),
            ],
            max_total_chars=cfg.max_total_chars,
            max_segments=cfg.max_segments,
        )
    app.state.file_inspector = FileGuardrailsInspector(app.state.orchestrator)
    app.state.settings = cfg

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, _exc: RequestValidationError) -> JSONResponse:
        # Never echo raw invalid body fields in error messages or logs
        req_id = request.headers.get("X-Request-ID", "unknown")
        err = InternalError(
            error=ErrorDetail(message="Invalid inspection request", code="invalid_request"),
            request_id=req_id,
        )
        return JSONResponse(status_code=status.HTTP_400_BAD_REQUEST, content=err.model_dump())

    @app.get("/healthz", response_model=HealthStatus)
    async def healthz() -> HealthStatus:
        return HealthStatus(status="ok")

    @app.get("/readyz", response_model=HealthStatus)
    async def readyz(request: Request) -> JSONResponse:
        orch = getattr(request.app.state, "orchestrator", None)
        if orch is None:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content=HealthStatus(status="unavailable").model_dump(),
            )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content=HealthStatus(status="ok").model_dump(),
        )

    async def _handle_inspect(
        direction: str,
        payload: InspectRequest,
        authorization: str | None,
        request: Request,
    ) -> JSONResponse | InspectResponse:
        active_cfg: Settings = request.app.state.settings
        if not _verify_internal_auth(authorization, active_cfg.internal_token):
            err = InternalError(
                error=ErrorDetail(message="Unauthorized gateway service identity", code="unauthorized"),
                request_id=payload.request_id,
            )
            return JSONResponse(status_code=status.HTTP_401_UNAUTHORIZED, content=err.model_dump())

        orch: GuardrailsOrchestrator = request.app.state.orchestrator
        try:
            res = await orch.inspect(payload, direction=direction)
        except PayloadTooLargeError:
            err = InternalError(
                error=ErrorDetail(message="Inspection payload exceeds limits", code="invalid_request"),
                request_id=payload.request_id,
            )
            return JSONResponse(status_code=status.HTTP_400_BAD_REQUEST, content=err.model_dump())

        categories = sorted({f.category for f in res.findings})
        _log_metadata(
            "guardrails_inspect",
            request_id=payload.request_id,
            tenant_id=payload.tenant_id,
            application_id=payload.application_id,
            direction=direction,
            decision=res.decision,
            mandatory_ok=res.mandatory_ok,
            finding_count=len(res.findings),
            categories=categories,
            duration_ms=res.duration_ms,
        )

        if not res.mandatory_ok:
            err = InternalError(
                error=ErrorDetail(message="Mandatory security scanner unavailable", code="security_unavailable"),
                request_id=payload.request_id,
            )
            return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=err.model_dump())

        return res

    @app.post("/internal/v1/inspect/input", response_model=InspectResponse)
    async def inspect_input(
        payload: InspectRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> JSONResponse | InspectResponse:
        return await _handle_inspect("input", payload, authorization, request)

    @app.post("/internal/v1/inspect/output", response_model=InspectResponse)
    async def inspect_output(
        payload: InspectRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> JSONResponse | InspectResponse:
        return await _handle_inspect("output", payload, authorization, request)

    @app.post("/internal/v1/inspect/file", response_model=FileInspectResponse)
    async def inspect_file(
        payload: FileInspectRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> JSONResponse | FileInspectResponse:
        active_cfg: Settings = request.app.state.settings
        if not _verify_internal_auth(authorization, active_cfg.internal_token):
            err = InternalError(
                error=ErrorDetail(message="Unauthorized gateway service identity", code="unauthorized"),
                request_id=payload.request_id,
            )
            return JSONResponse(status_code=status.HTTP_401_UNAUTHORIZED, content=err.model_dump())

        inspector: FileGuardrailsInspector = request.app.state.file_inspector
        res = await inspector.inspect_file(payload)
        categories = sorted({f.category for f in res.findings})
        _log_metadata(
            "guardrails_inspect_file",
            request_id=payload.request_id,
            tenant_id=payload.tenant_id,
            application_id=payload.application_id,
            detected_file_type=res.detected_file_type,
            declared_extension=res.declared_extension,
            spoofed_extension=res.spoofed_extension,
            decoding_layers=res.decoding_layers,
            decision=res.decision,
            mandatory_ok=res.mandatory_ok,
            finding_count=len(res.findings),
            categories=categories,
            duration_ms=res.duration_ms,
        )
        if not res.mandatory_ok:
            err = InternalError(
                error=ErrorDetail(message="Mandatory file security scanner unavailable", code="security_unavailable"),
                request_id=payload.request_id,
            )
            return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=err.model_dump())
        return res

    return app


app = create_app()
