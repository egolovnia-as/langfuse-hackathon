from __future__ import annotations

from dataclasses import asdict

from protection_agent.models import (
    ActionStatus,
    Asset,
    Finding,
    Observation,
    RemediationAction,
    RunReport,
)


def report_to_payload(report: RunReport) -> dict[str, object]:
    return {
        "run_id": report.run_id,
        "status": report.status.value,
        "error": report.error,
        "assets": [_asset_to_payload(asset) for asset in report.assets],
        "observations": [_observation_to_payload(observation) for observation in report.observations],
        "findings": [_finding_to_payload(finding) for finding in report.findings],
        "actions": [_action_to_payload(action) for action in report.actions],
        "decisions": [asdict(decision) for decision in report.decisions],
    }


def _asset_to_payload(asset: Asset) -> dict[str, object]:
    return {
        "asset_id": asset.asset_id,
        "asset_type": asset.asset_type.value,
        "name": asset.name,
        "endpoint": asset.endpoint,
        "metadata": asset.metadata,
    }


def _observation_to_payload(observation: Observation) -> dict[str, object]:
    return {
        "asset_id": observation.asset_id,
        "collection_name": observation.collection_name,
        "sample_count": observation.sample_count,
        "source_plugin": observation.source_plugin,
        "metadata": observation.metadata,
        "fields": [
            {
                "name": field.name,
                "inferred_type": field.inferred_type,
                "fingerprint": field.fingerprint,
                "evidence": list(field.evidence),
            }
            for field in observation.fields
        ],
    }


def _finding_to_payload(finding: Finding) -> dict[str, object]:
    return {
        "asset_id": finding.asset_id,
        "collection_name": finding.collection_name,
        "field_name": finding.field_name,
        "classification": finding.classification.value,
        "confidence": finding.confidence,
        "policy_basis": finding.policy_basis,
        "evidence": list(finding.evidence),
        "is_new": finding.is_new,
    }


def _action_to_payload(action: RemediationAction) -> dict[str, object]:
    return {
        "action_id": action.action_id,
        "target_asset_id": action.target_asset_id,
        "kind": action.kind,
        "description": action.description,
        "config_path": action.config_path,
        "config_format": action.config_format,
        "config_key": action.config_key,
        "previous_value": action.previous_value,
        "desired_value": action.desired_value,
        "status": action.status.value
        if isinstance(action.status, ActionStatus)
        else str(action.status),
        "verification_details": action.verification_details,
    }
