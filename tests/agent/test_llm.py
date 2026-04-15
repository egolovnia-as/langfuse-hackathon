from __future__ import annotations

import json

import httpx
import respx

from protection_agent.config import AppConfig
from protection_agent.llm import OpenAIResponsesDecisionPolicy
from protection_agent.models import Classification, Finding, Observation, ObservationField


def _observations() -> tuple[Observation, ...]:
    return (
        Observation(
            asset_id="database:mongo",
            collection_name="users",
            fields=(
                ObservationField(
                    name="email",
                    inferred_type="string",
                    fingerprint="fp-1",
                    evidence=("alice@example.com",),
                ),
                ObservationField(
                    name="preferences",
                    inferred_type="object",
                    fingerprint="fp-2",
                    evidence=('{"contact_email":"alice@example.com"}',),
                ),
            ),
            sample_count=1,
            source_plugin="demo-observer",
        ),
    )


def _findings() -> tuple[Finding, ...]:
    return (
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
        Finding(
            asset_id="database:mongo",
            collection_name="users",
            field_name="preferences",
            classification=Classification.NON_SENSITIVE,
            confidence=0.61,
            policy_basis="rule",
            evidence=("sample:object",),
            is_new=True,
        ),
    )


@respx.mock
def test_chatgpt_model_uses_plain_json_prompt_for_response_parsing() -> None:
    route = respx.post("https://api.openai.com/responses").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "resp_123",
                "output": [
                    {
                        "type": "message",
                        "content": [
                            {
                                "type": "output_text",
                                "text": json.dumps(
                                    {
                                        "decisions": [
                                            {
                                                "asset_id": "database:mongo",
                                                "collection_name": "users",
                                                "field_name": "preferences",
                                                "classification": "pii",
                                                "confidence": 0.88,
                                                "rationale": "Embedded contact email makes the field personal data.",
                                            }
                                        ]
                                    }
                                ),
                            }
                        ],
                    }
                ],
            },
        )
    )
    policy = OpenAIResponsesDecisionPolicy.from_config(
        AppConfig.from_env(
            {
                "PROTECTION_AGENT_LLM_MODE": "assist",
                "PROTECTION_AGENT_LLM_API_BASE_URL": "https://api.openai.com",
                "PROTECTION_AGENT_LLM_API_KEY": "test-key",
                "PROTECTION_AGENT_LLM_MODEL": "chatgpt-4o-latest",
                "PROTECTION_AGENT_LLM_TIMEOUT_SECONDS": "5.0",
            }
        )
    )
    assert policy is not None

    result = policy.review(_observations(), _findings())

    assert route.called is True
    request_payload = json.loads(route.calls[0].request.content.decode("utf-8"))
    assert "text" not in request_payload
    assert result.response_id == "resp_123"
    assert result.decisions[0].field_name == "preferences"
