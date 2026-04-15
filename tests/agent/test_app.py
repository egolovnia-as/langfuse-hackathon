from __future__ import annotations

from dataclasses import dataclass
from typing import cast

from fastapi.testclient import TestClient

from protection_agent.app import create_app
from protection_agent.config import AppConfig
from protection_agent.models import (
    Asset,
    AssetType,
    Classification,
    DecisionRecord,
    Finding,
    RemediationMode,
    RunReport,
    RunStatus,
)
from protection_agent.runtime import ProtectionAgentRuntime


@dataclass
class FakeRuntime:
    config: AppConfig
    report: RunReport
    requested_modes: list[tuple[RemediationMode | None, str]]

    def run_once(
        self,
        remediation_mode: RemediationMode | None = None,
        *,
        trigger_source: str = "runtime",
    ) -> RunReport:
        self.requested_modes.append((remediation_mode, trigger_source))
        return self.report

    def config_snapshot(self) -> dict[str, object]:
        return {
            "service_base_url": self.config.service_base_url,
            "remediation_mode": self.config.remediation_mode.value,
            "state_path": str(self.config.state_path),
            "proxy_config_path": str(self.config.proxy_config_path),
            "demo_config_path": str(self.config.demo_config_path)
            if self.config.demo_config_path
            else None,
            "llm": {
                "mode": self.config.llm_mode,
                "api_base_url": self.config.llm_api_base_url,
                "model": self.config.llm_model,
                "api_key_configured": bool(self.config.llm_api_key),
            },
            "langfuse": {
                "base_url": self.config.langfuse_base_url,
                "tracing_enabled": self.config.langfuse_tracing_enabled,
                "public_key_configured": bool(self.config.langfuse_public_key),
                "secret_key_configured": bool(self.config.langfuse_secret_key),
                "environment": self.config.langfuse_environment,
                "release": self.config.langfuse_release,
            },
        }


def _config() -> AppConfig:
    return AppConfig.from_env(
        {
            "PROTECTION_AGENT_STATE_PATH": ".protection-agent/state.sqlite",
            "PROTECTION_AGENT_REMEDIATION_MODE": "plan-only",
            "PROTECTION_AGENT_SERVICE_BASE_URL": "http://127.0.0.1:8010",
            "PROTECTION_AGENT_PROXY_CONFIG_PATH": "demo/config/runtime/proxy-config.json",
            "PROTECTION_AGENT_DEMO_CONFIG_PATH": "demo/config/runtime/demo-api.env",
            "PROTECTION_AGENT_LLM_MODE": "assist",
            "PROTECTION_AGENT_LLM_API_KEY": "test-key",
            "PROTECTION_AGENT_LLM_MODEL": "chatgpt-4o-latest",
        }
    )


def _report() -> RunReport:
    return RunReport(
        run_id="run-123",
        status=RunStatus.SUCCEEDED,
        assets=(
            Asset(
                asset_id="api:demo-api",
                asset_type=AssetType.API,
                name="demo-api",
                endpoint="http://127.0.0.1:8000",
            ),
        ),
        observations=(),
        findings=(
            Finding(
                asset_id="database:mongo",
                collection_name="users",
                field_name="email",
                classification=Classification.PII,
                confidence=0.95,
                policy_basis="rule",
                evidence=("field-name:email",),
                is_new=True,
            ),
        ),
        actions=(),
        decisions=(
            DecisionRecord(
                run_id="run-123",
                stage="classification-assist",
                subject="llm-policy",
                options_considered=("deterministic-only", "llm-upgrade-assist"),
                options_tried=("llm-upgrade-assist",),
                worked=("llm-upgrade-assist",),
                did_not_work=(),
                decision="apply-llm-upgrades",
                rationale="upgrade",
            ),
        ),
    )


def test_app_exposes_health_config_and_run_endpoints() -> None:
    runtime = FakeRuntime(config=_config(), report=_report(), requested_modes=[])
    app = create_app(runtime=cast(ProtectionAgentRuntime, runtime))

    with TestClient(app) as client:
        health_response = client.get("/health")
        config_response = client.get("/config")
        run_response = client.post("/runs", json={"remediation_mode": "apply"})

    assert health_response.status_code == 200
    assert health_response.json() == {"status": "ok"}

    assert config_response.status_code == 200
    assert config_response.json()["llm"]["api_key_configured"] is True
    assert config_response.json()["llm"]["model"] == "chatgpt-4o-latest"
    assert config_response.json()["langfuse"]["public_key_configured"] is False

    assert run_response.status_code == 200
    assert run_response.json()["run_id"] == "run-123"
    assert runtime.requested_modes == [(RemediationMode.APPLY, "http")]
