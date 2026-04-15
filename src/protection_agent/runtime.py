from __future__ import annotations

from dataclasses import dataclass

from protection_agent.config import AppConfig
from protection_agent.models import RemediationMode, RunReport
from protection_agent.orchestrator import Orchestrator
from protection_agent.tracing import run_output_payload, trace_run, update_current_span


@dataclass(slots=True)
class ProtectionAgentRuntime:
    config: AppConfig

    def run_once(
        self,
        remediation_mode: RemediationMode | None = None,
        *,
        trigger_source: str = "runtime",
    ) -> RunReport:
        effective_config = self.config
        if remediation_mode is not None:
            effective_config = self.config.with_remediation_mode(remediation_mode)
        with trace_run(
            effective_config,
            trigger_source=trigger_source,
            remediation_mode=effective_config.remediation_mode,
        ):
            update_current_span(
                effective_config,
                metadata={
                    "api_service_name": effective_config.api_service_name,
                    "proxy_service_name": effective_config.proxy_service_name,
                },
            )
            report = Orchestrator(effective_config).run_once()
            update_current_span(effective_config, output=run_output_payload(report))
            return report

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
