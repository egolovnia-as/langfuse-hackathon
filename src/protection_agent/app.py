from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import cast

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from protection_agent.config import AppConfig
from protection_agent.models import RemediationMode
from protection_agent.payloads import report_to_payload
from protection_agent.runtime import ProtectionAgentRuntime
from protection_agent.tracing import flush_traces


class RunRequest(BaseModel):
    remediation_mode: RemediationMode | None = None


def _get_runtime(request: Request) -> ProtectionAgentRuntime:
    return cast(ProtectionAgentRuntime, request.app.state.runtime)


def create_app(
    config: AppConfig | None = None,
    runtime: ProtectionAgentRuntime | None = None,
) -> FastAPI:
    runtime = runtime or ProtectionAgentRuntime(config or AppConfig.from_env())

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        yield
        flush_traces(_get_runtime_from_app(app).config)

    app = FastAPI(title="protection-agent", version="0.1.0", lifespan=lifespan)
    app.state.runtime = runtime

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/config")
    def config_payload(request: Request) -> dict[str, object]:
        return _get_runtime(request).config_snapshot()

    @app.post("/runs")
    def create_run(payload: RunRequest, request: Request) -> JSONResponse:
        report = _get_runtime(request).run_once(payload.remediation_mode, trigger_source="http")
        status_code = 200 if report.error is None else 500
        return JSONResponse(status_code=status_code, content=report_to_payload(report))

    return app


def _get_runtime_from_app(app: FastAPI) -> ProtectionAgentRuntime:
    return cast(ProtectionAgentRuntime, app.state.runtime)
