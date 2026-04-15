from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from langfuse import get_client

from protection_agent.config import AppConfig
from protection_agent.models import Classification, Finding, Observation
from protection_agent.tracing import build_openai_client, langfuse_enabled


@dataclass(frozen=True, slots=True)
class FieldUpgradeDecision:
    asset_id: str
    collection_name: str
    field_name: str
    classification: Classification
    confidence: float
    rationale: str


@dataclass(frozen=True, slots=True)
class DecisionPolicyResult:
    decisions: tuple[FieldUpgradeDecision, ...]
    response_id: str | None


class OpenAIResponsesDecisionPolicy:
    def __init__(
        self,
        *,
        model: str,
        client: Any,
        tracing_enabled: bool,
    ) -> None:
        self._model = model
        self._client = client
        self._tracing_enabled = tracing_enabled

    @classmethod
    def from_config(cls, config: AppConfig) -> OpenAIResponsesDecisionPolicy | None:
        if config.llm_mode != "assist":
            return None
        if not config.llm_api_base_url or not config.llm_api_key or not config.llm_model:
            return None
        return cls(
            model=config.llm_model,
            client=build_openai_client(config),
            tracing_enabled=langfuse_enabled(config),
        )

    def review(
        self,
        observations: tuple[Observation, ...],
        findings: tuple[Finding, ...],
    ) -> DecisionPolicyResult:
        response: Any
        request_payload: dict[str, object] = {
            "model": self._model,
            "input": [
                {
                    "role": "system",
                    "content": [
                        {
                            "type": "input_text",
                            "text": (
                                "You review persisted-data findings for GDPR-oriented personal-data "
                                "classification. Return only fields that should be upgraded to pii. "
                                "Do not downgrade existing pii findings. Do not classify operational "
                                "metadata or generic preferences as pii unless the evidence clearly "
                                "shows a personal identifier."
                            ),
                        }
                    ],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "input_text",
                            "text": self._prompt_body(observations, findings),
                        }
                    ],
                },
            ],
        }
        if not _requires_plain_json_prompt(self._model):
            request_payload["text"] = {
                "format": {
                    "type": "json_schema",
                    "name": "field_upgrade_decisions",
                    "strict": True,
                    "schema": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "decisions": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "additionalProperties": False,
                                    "properties": {
                                        "asset_id": {"type": "string"},
                                        "collection_name": {"type": "string"},
                                        "field_name": {"type": "string"},
                                        "classification": {
                                            "type": "string",
                                            "enum": [Classification.PII.value],
                                        },
                                        "confidence": {
                                            "type": "number",
                                            "minimum": 0.0,
                                            "maximum": 1.0,
                                        },
                                        "rationale": {"type": "string"},
                                    },
                                    "required": [
                                        "asset_id",
                                        "collection_name",
                                        "field_name",
                                        "classification",
                                        "confidence",
                                        "rationale",
                                    ],
                                },
                            }
                        },
                        "required": ["decisions"],
                    },
                }
            }
        if self._tracing_enabled:
            with get_client().start_as_current_observation(
                name="llm.review-findings",
                as_type="span",
                input={
                    "observation_count": len(observations),
                    "finding_count": len(findings),
                    "model": self._model,
                },
            ):
                response = self._client.responses.create(
                    **request_payload,
                    name="openai.responses.review-findings",
                    metadata={"component": "classification-assist"},
                )
                response_payload = response.model_dump()
                decisions_payload = json.loads(
                    response.output_text or _extract_output_text(response_payload)
                )
                get_client().update_current_span(
                    output={
                        "response_id": str(response.id) if response.id else "",
                        "decision_count": len(decisions_payload.get("decisions", []))
                        if isinstance(decisions_payload, dict)
                        else 0,
                    }
                )
        else:
            response = self._client.responses.create(**request_payload)
            response_payload = response.model_dump()
            decisions_payload = json.loads(
                response.output_text or _extract_output_text(response_payload)
            )
        if not isinstance(decisions_payload, dict):
            raise RuntimeError("LLM response payload must be a JSON object")
        raw_decisions = decisions_payload.get("decisions", [])
        if not isinstance(raw_decisions, list):
            raise RuntimeError("LLM response decisions must be a JSON array")
        decisions: list[FieldUpgradeDecision] = []
        for item in raw_decisions:
            if not isinstance(item, dict):
                raise RuntimeError("LLM decision items must be JSON objects")
            decisions.append(
                FieldUpgradeDecision(
                    asset_id=str(item["asset_id"]),
                    collection_name=str(item["collection_name"]),
                    field_name=str(item["field_name"]),
                    classification=Classification(str(item["classification"])),
                    confidence=float(item["confidence"]),
                    rationale=str(item["rationale"]).strip(),
                )
            )
        return DecisionPolicyResult(
            decisions=tuple(decisions),
            response_id=str(response.id) if response.id else None,
        )

    def _prompt_body(
        self,
        observations: tuple[Observation, ...],
        findings: tuple[Finding, ...],
    ) -> str:
        prompt_payload = {
            "instructions": {
                "return_only_upgrades": True,
                "allowed_classifications": [Classification.PII.value],
                "response_format": (
                    'Return a single JSON object with a "decisions" array and no markdown.'
                ),
            },
            "observations": [
                {
                    "asset_id": observation.asset_id,
                    "collection_name": observation.collection_name,
                    "fields": [
                        {
                            "name": field.name,
                            "inferred_type": field.inferred_type,
                            "evidence": list(field.evidence),
                        }
                        for field in observation.fields
                    ],
                }
                for observation in observations
            ],
            "findings": [
                {
                    "asset_id": finding.asset_id,
                    "collection_name": finding.collection_name,
                    "field_name": finding.field_name,
                    "classification": finding.classification.value,
                    "confidence": finding.confidence,
                    "policy_basis": finding.policy_basis,
                    "evidence": list(finding.evidence),
                    "is_new": finding.is_new,
                }
                for finding in findings
            ],
        }
        return json.dumps(prompt_payload, indent=2, sort_keys=True)


def apply_policy_upgrades(
    findings: tuple[Finding, ...],
    result: DecisionPolicyResult,
) -> tuple[Finding, ...]:
    decision_map = {
        (item.asset_id, item.collection_name, item.field_name): item for item in result.decisions
    }
    updated: list[Finding] = []
    for finding in findings:
        decision = decision_map.get((finding.asset_id, finding.collection_name, finding.field_name))
        if decision is None or finding.classification == Classification.PII:
            updated.append(finding)
            continue
        updated.append(
            Finding(
                asset_id=finding.asset_id,
                collection_name=finding.collection_name,
                field_name=finding.field_name,
                classification=Classification.PII,
                confidence=max(finding.confidence, decision.confidence),
                policy_basis=decision.rationale,
                evidence=tuple((*finding.evidence, "llm-upgrade:pii")),
                is_new=finding.is_new,
            )
        )
    return tuple(updated)


def _extract_output_text(response_payload: dict[str, object]) -> str:
    output = response_payload.get("output", [])
    if not isinstance(output, list):
        raise RuntimeError("LLM response output must be a JSON array")
    chunks: list[str] = []
    for item in output:
        if not isinstance(item, dict) or item.get("type") != "message":
            continue
        content = item.get("content", [])
        if not isinstance(content, list):
            continue
        for content_item in content:
            if not isinstance(content_item, dict):
                continue
            if content_item.get("type") == "output_text":
                text = content_item.get("text")
                if isinstance(text, str):
                    chunks.append(text)
    if not chunks:
        raise RuntimeError("LLM response did not include output text")
    return "".join(chunks)


def _requires_plain_json_prompt(model: str) -> bool:
    normalized = model.strip().casefold()
    return normalized.startswith("chatgpt-")
