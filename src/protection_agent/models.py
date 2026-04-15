from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class AssetType(StrEnum):
    API = "api"
    DATABASE = "database"
    PROXY = "proxy"


class Classification(StrEnum):
    PII = "pii"
    NON_SENSITIVE = "non-sensitive"


class RemediationMode(StrEnum):
    PLAN_ONLY = "plan-only"
    APPLY = "apply"


class RunStatus(StrEnum):
    STARTED = "started"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class ActionStatus(StrEnum):
    PLANNED = "planned"
    APPLIED = "applied"
    SKIPPED = "skipped"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class Asset:
    asset_id: str
    asset_type: AssetType
    name: str
    endpoint: str | None
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ObservationField:
    name: str
    inferred_type: str
    fingerprint: str
    evidence: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Observation:
    asset_id: str
    collection_name: str
    fields: tuple[ObservationField, ...]
    sample_count: int
    source_plugin: str
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Finding:
    asset_id: str
    collection_name: str
    field_name: str
    classification: Classification
    confidence: float
    policy_basis: str
    evidence: tuple[str, ...]
    is_new: bool


@dataclass(frozen=True, slots=True)
class RemediationAction:
    action_id: str
    target_asset_id: str
    kind: str
    description: str
    config_path: str | None
    config_format: str | None
    config_key: str | None
    previous_value: str | None
    desired_value: str | None
    status: ActionStatus = ActionStatus.PLANNED
    verification_details: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class DecisionRecord:
    run_id: str
    stage: str
    subject: str
    options_considered: tuple[str, ...]
    options_tried: tuple[str, ...]
    worked: tuple[str, ...]
    did_not_work: tuple[str, ...]
    decision: str
    rationale: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class RunReport:
    run_id: str
    status: RunStatus
    assets: tuple[Asset, ...]
    observations: tuple[Observation, ...]
    findings: tuple[Finding, ...]
    actions: tuple[RemediationAction, ...]
    decisions: tuple[DecisionRecord, ...]
    error: str | None = None
