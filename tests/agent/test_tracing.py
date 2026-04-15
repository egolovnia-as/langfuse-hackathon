from __future__ import annotations

from protection_agent.config import AppConfig
from protection_agent.tracing import build_openai_client, langfuse_enabled


def test_langfuse_enabled_requires_both_keys() -> None:
    config = AppConfig.from_env(
        {
            "LANGFUSE_PUBLIC_KEY": "pk-lf-test",
            "LANGFUSE_SECRET_KEY": "sk-lf-test",
            "LANGFUSE_TRACING_ENABLED": "true",
        }
    )

    assert langfuse_enabled(config) is True


def test_build_openai_client_returns_openai_shape_with_langfuse_enabled() -> None:
    config = AppConfig.from_env(
        {
            "PROTECTION_AGENT_LLM_API_KEY": "test-key",
            "LANGFUSE_PUBLIC_KEY": "pk-lf-test",
            "LANGFUSE_SECRET_KEY": "sk-lf-test",
            "LANGFUSE_TRACING_ENABLED": "true",
        }
    )

    client = build_openai_client(config)

    assert client.__class__.__module__ == "openai"
    assert client.__class__.__name__ == "OpenAI"


def test_build_openai_client_returns_plain_openai_without_langfuse_keys() -> None:
    config = AppConfig.from_env({"PROTECTION_AGENT_LLM_API_KEY": "test-key"})

    client = build_openai_client(config)

    assert client.__class__.__module__ == "openai"
    assert client.__class__.__name__ == "OpenAI"
