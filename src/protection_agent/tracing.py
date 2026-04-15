from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from langfuse import get_client, propagate_attributes
from openai import OpenAI

from protection_agent.config import AppConfig
from protection_agent.models import RemediationMode, RunReport


def langfuse_enabled(config: AppConfig) -> bool:
    return (
        config.langfuse_tracing_enabled
        and bool(config.langfuse_public_key)
        and bool(config.langfuse_secret_key)
    )


def build_openai_client(config: AppConfig) -> OpenAI:
    client_class = OpenAI
    if langfuse_enabled(config):
        from langfuse.openai import OpenAI as LangfuseOpenAI  # type: ignore[attr-defined]

        client_class = LangfuseOpenAI
    client_kwargs: dict[str, Any] = {
        "api_key": config.llm_api_key,
        "timeout": config.llm_timeout_seconds,
    }
    if config.llm_api_base_url:
        client_kwargs["base_url"] = config.llm_api_base_url
    return client_class(**client_kwargs)


@contextmanager
def trace_run(
    config: AppConfig,
    *,
    trigger_source: str,
    remediation_mode: RemediationMode,
) -> Iterator[None]:
    if not langfuse_enabled(config):
        yield
        return
    metadata = {
        "llm_mode": config.llm_mode,
        "trigger_source": trigger_source,
        "remediation_mode": remediation_mode.value,
    }
    with get_client().start_as_current_observation(
        name="protection-agent.run",
        as_type="span",
        input={"remediation_mode": remediation_mode.value},
        metadata=metadata,
    ):
        with propagate_attributes(
            tags=["protection-agent", trigger_source],
            metadata=metadata,
            trace_name="protection-agent.run",
        ):
            yield


@contextmanager
def trace_span(
    config: AppConfig,
    *,
    name: str,
    input: Any = None,
    metadata: Any = None,
) -> Iterator[None]:
    if not langfuse_enabled(config):
        yield
        return
    with get_client().start_as_current_observation(
        name=name,
        as_type="span",
        input=input,
        metadata=metadata,
    ):
        yield


def update_current_span(
    config: AppConfig,
    *,
    input: Any = None,
    output: Any = None,
    metadata: Any = None,
) -> None:
    if not langfuse_enabled(config):
        return
    get_client().update_current_span(input=input, output=output, metadata=metadata)


def flush_traces(config: AppConfig) -> None:
    if not langfuse_enabled(config):
        return
    get_client().flush()


def run_output_payload(report: RunReport) -> dict[str, object]:
    return {
        "run_id": report.run_id,
        "status": report.status.value,
        "assets": len(report.assets),
        "observations": len(report.observations),
        "findings": len(report.findings),
        "actions": len(report.actions),
        "error": report.error,
    }
