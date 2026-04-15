from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, replace
from pathlib import Path

from protection_agent.models import RemediationMode


@dataclass(frozen=True, slots=True)
class AppConfig:
    state_path: Path
    remediation_mode: RemediationMode
    service_base_url: str
    api_service_name: str
    api_base_url: str | None
    api_schema_source: str | None
    mongo_service_name: str
    mongo_uri: str | None
    mongo_database: str
    mongo_collection: str
    mongo_sample_source: str | None
    mongo_sample_limit: int
    proxy_service_name: str
    proxy_base_url: str | None
    proxy_config_path: Path
    demo_config_path: Path | None
    demo_config_format: str
    demo_config_key: str
    direct_route_value: str
    proxy_route_value: str
    restart_command: tuple[str, ...]
    verify_url: str | None
    verify_route_key: str | None
    verify_expected_value: str | None
    llm_mode: str
    llm_api_base_url: str | None
    llm_api_key: str | None
    llm_model: str | None
    llm_timeout_seconds: float
    langfuse_public_key: str | None
    langfuse_secret_key: str | None
    langfuse_base_url: str | None
    langfuse_tracing_enabled: bool
    langfuse_environment: str | None
    langfuse_release: str | None
    plugin_entrypoint_group: str = "protection_agent.plugins"
    enabled_builtin_plugins: tuple[str, ...] = field(
        default=("configured-environment", "demo-observer", "gdpr-classifier", "proxy-remediator")
    )

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> AppConfig:
        values = environ or dict(os.environ)
        remediation_raw = values.get(
            "PROTECTION_AGENT_REMEDIATION_MODE", RemediationMode.PLAN_ONLY.value
        )
        remediation_mode = RemediationMode(remediation_raw)
        restart_command = _parse_command_json(values.get("PROTECTION_AGENT_RESTART_COMMAND_JSON"))
        demo_config_path = values.get("PROTECTION_AGENT_DEMO_CONFIG_PATH")
        api_base_url = values.get("PROTECTION_AGENT_API_BASE_URL", "http://127.0.0.1:8000")
        proxy_base_url = values.get("PROTECTION_AGENT_PROXY_BASE_URL", "http://127.0.0.1:8001")
        api_schema_source = values.get(
            "PROTECTION_AGENT_API_SCHEMA_SOURCE", f"{api_base_url}/openapi.json"
        )
        verify_url = values.get("PROTECTION_AGENT_VERIFY_URL", f"{api_base_url}/config")
        return cls(
            state_path=Path(
                values.get("PROTECTION_AGENT_STATE_PATH", ".protection-agent/state.sqlite")
            ),
            remediation_mode=remediation_mode,
            service_base_url=values.get(
                "PROTECTION_AGENT_SERVICE_BASE_URL", "http://127.0.0.1:8010"
            ),
            api_service_name=values.get("PROTECTION_AGENT_API_SERVICE_NAME", "demo-api"),
            api_base_url=api_base_url,
            api_schema_source=api_schema_source,
            mongo_service_name=values.get("PROTECTION_AGENT_MONGO_SERVICE_NAME", "mongo"),
            mongo_uri=values.get("PROTECTION_AGENT_MONGO_URI", "mongodb://127.0.0.1:27017"),
            mongo_database=values.get("PROTECTION_AGENT_MONGO_DATABASE", "demo_users"),
            mongo_collection=values.get("PROTECTION_AGENT_MONGO_COLLECTION", "users"),
            mongo_sample_source=values.get("PROTECTION_AGENT_MONGO_SAMPLE_SOURCE"),
            mongo_sample_limit=int(values.get("PROTECTION_AGENT_MONGO_SAMPLE_LIMIT", "5")),
            proxy_service_name=values.get(
                "PROTECTION_AGENT_PROXY_SERVICE_NAME", "pseudonymization-proxy"
            ),
            proxy_base_url=proxy_base_url,
            proxy_config_path=Path(
                values.get(
                    "PROTECTION_AGENT_PROXY_CONFIG_PATH",
                    "demo/config/runtime/proxy-config.json",
                )
            ),
            demo_config_path=Path(demo_config_path)
            if demo_config_path
            else Path("demo/config/runtime/demo-api.env"),
            demo_config_format=values.get("PROTECTION_AGENT_DEMO_CONFIG_FORMAT", "env"),
            demo_config_key=values.get("PROTECTION_AGENT_DEMO_CONFIG_KEY", "DEMO_DATA_MODE"),
            direct_route_value=values.get("PROTECTION_AGENT_DEMO_DIRECT_VALUE", "direct"),
            proxy_route_value=values.get("PROTECTION_AGENT_DEMO_PROXY_VALUE", "proxy"),
            restart_command=restart_command,
            verify_url=verify_url,
            verify_route_key=values.get("PROTECTION_AGENT_VERIFY_ROUTE_KEY", "data_mode"),
            verify_expected_value=values.get("PROTECTION_AGENT_VERIFY_EXPECTED_VALUE", "proxy"),
            llm_mode=values.get("PROTECTION_AGENT_LLM_MODE", "disabled").strip().lower(),
            llm_api_base_url=values.get(
                "PROTECTION_AGENT_LLM_API_BASE_URL", "https://api.openai.com"
            ),
            llm_api_key=values.get("PROTECTION_AGENT_LLM_API_KEY") or values.get("OPENAI_API_KEY"),
            llm_model=values.get("PROTECTION_AGENT_LLM_MODEL", "chatgpt-4o-latest"),
            llm_timeout_seconds=float(
                values.get("PROTECTION_AGENT_LLM_TIMEOUT_SECONDS", "15.0")
            ),
            langfuse_public_key=values.get("LANGFUSE_PUBLIC_KEY"),
            langfuse_secret_key=values.get("LANGFUSE_SECRET_KEY"),
            langfuse_base_url=values.get("LANGFUSE_BASE_URL") or values.get("LANGFUSE_HOST"),
            langfuse_tracing_enabled=_parse_bool(
                values.get("LANGFUSE_TRACING_ENABLED"),
                default=True,
            ),
            langfuse_environment=values.get("LANGFUSE_TRACING_ENVIRONMENT"),
            langfuse_release=values.get("LANGFUSE_RELEASE"),
        )

    def with_remediation_mode(self, remediation_mode: RemediationMode) -> AppConfig:
        return replace(self, remediation_mode=remediation_mode)


def _parse_command_json(raw_value: str | None) -> tuple[str, ...]:
    if not raw_value:
        return ()
    parsed = json.loads(raw_value)
    if not isinstance(parsed, list) or not all(isinstance(item, str) and item for item in parsed):
        raise ValueError(
            "PROTECTION_AGENT_RESTART_COMMAND_JSON must be a JSON array of non-empty strings"
        )
    return tuple(parsed)


def _parse_bool(raw_value: str | None, *, default: bool) -> bool:
    if raw_value is None:
        return default
    return raw_value.strip().lower() not in {"0", "false", "no", "off"}
