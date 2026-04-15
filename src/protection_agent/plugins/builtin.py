from __future__ import annotations

import hashlib
import http.client
import json
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, ClassVar

from protection_agent.config import AppConfig
from protection_agent.models import (
    ActionStatus,
    Asset,
    AssetType,
    Classification,
    Finding,
    Observation,
    ObservationField,
    RemediationAction,
)
from protection_agent.plugins.base import PluginMetadata


class ConfiguredEnvironmentSource:
    metadata = PluginMetadata(
        plugin_id="configured-environment", capability="source", version="1.0.0"
    )

    def discover(self, config: AppConfig) -> tuple[Asset, ...]:
        assets = [
            Asset(
                asset_id="api:demo-api",
                asset_type=AssetType.API,
                name=config.api_service_name,
                endpoint=config.api_base_url,
                metadata={"schema_source": config.api_schema_source or ""},
            ),
            Asset(
                asset_id="database:mongo",
                asset_type=AssetType.DATABASE,
                name=config.mongo_service_name,
                endpoint=config.mongo_uri,
                metadata={
                    "database": config.mongo_database,
                    "collection": config.mongo_collection,
                    "sample_source": config.mongo_sample_source or "",
                },
            ),
        ]
        if config.proxy_base_url or config.demo_config_path:
            assets.append(
                Asset(
                    asset_id="proxy:pseudonymization",
                    asset_type=AssetType.PROXY,
                    name=config.proxy_service_name,
                    endpoint=config.proxy_base_url,
                    metadata={
                        "config_path": str(config.demo_config_path)
                        if config.demo_config_path
                        else "",
                        "config_format": config.demo_config_format,
                    },
                )
            )
        return tuple(assets)


class DemoObserver:
    metadata = PluginMetadata(plugin_id="demo-observer", capability="analyzer", version="1.0.0")

    def analyze(self, config: AppConfig, assets: tuple[Asset, ...]) -> tuple[Observation, ...]:
        observations: list[Observation] = []
        for asset in assets:
            if asset.asset_type == AssetType.API and config.api_schema_source:
                payload = _read_json_source(config.api_schema_source)
                observation = _observation_from_payload(
                    asset.asset_id, payload, self.metadata.plugin_id
                )
                if observation is not None:
                    observations.append(observation)
            if asset.asset_type == AssetType.DATABASE:
                payload = _load_database_payload(config)
                observation = _observation_from_payload(
                    asset.asset_id,
                    payload,
                    self.metadata.plugin_id,
                    fallback_collection=config.mongo_collection,
                )
                if observation is not None:
                    observations.append(observation)
        return tuple(observations)


class GdprClassifier:
    metadata = PluginMetadata(plugin_id="gdpr-classifier", capability="classifier", version="1.0.0")

    _pii_field_names: ClassVar[frozenset[str]] = frozenset(
        {
            "email",
            "full_name",
            "first_name",
            "last_name",
            "name",
            "phone",
            "address",
        }
    )

    def classify(
        self,
        config: AppConfig,
        observations: tuple[Observation, ...],
        known_fingerprints: dict[tuple[str, str], dict[str, set[str]]],
    ) -> tuple[Finding, ...]:
        findings: list[Finding] = []
        for observation in observations:
            fingerprint_map = known_fingerprints.get(
                (observation.asset_id, observation.collection_name), {}
            )
            for field in observation.fields:
                normalized = field.name.casefold()
                classification = Classification.NON_SENSITIVE
                evidence = list(field.evidence)
                policy_basis = "GDPR Art. 4(1): data does not identify a natural person on its own"
                confidence = 0.61
                if normalized in self._pii_field_names:
                    classification = Classification.PII
                    evidence.append(f"field-name:{normalized}")
                    policy_basis = "GDPR Art. 4(1): field directly identifies or can single out a natural person"
                    confidence = 0.95
                elif any("@" in item for item in field.evidence):
                    classification = Classification.PII
                    evidence.append("value-pattern:email")
                    policy_basis = "GDPR Art. 4(1): value pattern indicates direct identifier"
                    confidence = 0.9
                is_new = field.fingerprint not in fingerprint_map.get(field.name, set())
                findings.append(
                    Finding(
                        asset_id=observation.asset_id,
                        collection_name=observation.collection_name,
                        field_name=field.name,
                        classification=classification,
                        confidence=confidence,
                        policy_basis=policy_basis,
                        evidence=tuple(evidence),
                        is_new=is_new,
                    )
                )
        return tuple(findings)


class ProxyRemediator:
    metadata = PluginMetadata(
        plugin_id="proxy-remediator", capability="remediator", version="1.0.0"
    )

    def plan(
        self, config: AppConfig, assets: tuple[Asset, ...], findings: tuple[Finding, ...]
    ) -> tuple[RemediationAction, ...]:
        pii_fields = tuple(
            sorted(
                {
                    finding.field_name
                    for finding in findings
                    if finding.classification == Classification.PII
                }
            )
        )
        if not pii_fields:
            return ()
        api_asset = next((asset for asset in assets if asset.asset_type == AssetType.API), None)
        if api_asset is None:
            return ()
        current_value = _read_current_route(config)
        current_proxy_fields = _read_current_proxy_fields(config)
        proxy_fields = tuple(sorted(set(pii_fields)))
        route_needs_update = current_value != config.proxy_route_value
        policy_needs_update = current_proxy_fields != proxy_fields
        if not route_needs_update and not policy_needs_update:
            return ()
        action = RemediationAction(
            action_id=str(uuid.uuid4()),
            target_asset_id=api_asset.asset_id,
            kind="reroute-through-proxy",
            description="Route API persistence through the pseudonymization proxy",
            config_path=str(config.demo_config_path) if config.demo_config_path else None,
            config_format=config.demo_config_format if config.demo_config_path else None,
            config_key=config.demo_config_key if config.demo_config_path else None,
            previous_value=current_value,
            desired_value=config.proxy_route_value,
            verification_details={
                "pii_fields": ",".join(proxy_fields),
                "route_needs_update": str(route_needs_update).lower(),
                "policy_needs_update": str(policy_needs_update).lower(),
            },
        )
        return (action,)

    def apply(
        self, config: AppConfig, actions: tuple[RemediationAction, ...]
    ) -> tuple[RemediationAction, ...]:
        applied: list[RemediationAction] = []
        for action in actions:
            if config.remediation_mode.value != "apply":
                applied.append(
                    _replace_action_status(
                        action,
                        ActionStatus.PLANNED,
                        dict(action.verification_details),
                    )
                )
                continue
            try:
                verification = _write_proxy_policy(config, action)
                verification.update(_write_route(config, action.desired_value))
                if config.restart_command:
                    completed = subprocess.run(
                        config.restart_command,
                        check=False,
                        capture_output=True,
                        text=True,
                    )
                    verification["restart_returncode"] = str(completed.returncode)
                    if completed.stdout:
                        verification["restart_stdout"] = completed.stdout.strip()
                    if completed.stderr:
                        verification["restart_stderr"] = completed.stderr.strip()
                    if completed.returncode != 0:
                        applied.append(
                            _replace_action_status(action, ActionStatus.FAILED, verification)
                        )
                        continue
                verification.update(_verify_route(config))
                applied.append(_replace_action_status(action, ActionStatus.APPLIED, verification))
            except Exception as error:
                applied.append(
                    _replace_action_status(
                        action,
                        ActionStatus.FAILED,
                        {"error": f"{type(error).__name__}: {error}"},
                    )
                )
        return tuple(applied)


BUILTIN_PLUGINS = {
    "configured-environment": ConfiguredEnvironmentSource,
    "demo-observer": DemoObserver,
    "gdpr-classifier": GdprClassifier,
    "proxy-remediator": ProxyRemediator,
}


def _load_database_payload(config: AppConfig) -> Any:
    if config.mongo_sample_source:
        return _read_json_source(config.mongo_sample_source)
    if config.mongo_uri:
        return _read_mongo_documents(
            mongo_uri=config.mongo_uri,
            database_name=config.mongo_database,
            collection_name=config.mongo_collection,
            sample_limit=config.mongo_sample_limit,
        )
    return []


def _replace_action_status(
    action: RemediationAction,
    status: ActionStatus,
    verification_details: dict[str, str],
) -> RemediationAction:
    return RemediationAction(
        action_id=action.action_id,
        target_asset_id=action.target_asset_id,
        kind=action.kind,
        description=action.description,
        config_path=action.config_path,
        config_format=action.config_format,
        config_key=action.config_key,
        previous_value=action.previous_value,
        desired_value=action.desired_value,
        status=status,
        verification_details=verification_details,
    )


def _read_json_source(source: str) -> Any:
    if source.startswith("http://") or source.startswith("https://"):
        with urllib.request.urlopen(source) as response:
            return json.loads(response.read().decode("utf-8"))
    candidate = Path(source)
    if candidate.exists():
        return json.loads(candidate.read_text(encoding="utf-8"))
    return json.loads(source)


def _read_mongo_documents(
    *,
    mongo_uri: str,
    database_name: str,
    collection_name: str,
    sample_limit: int,
) -> list[dict[str, Any]]:
    try:
        from pymongo import MongoClient
    except ImportError as error:
        raise RuntimeError("pymongo is required for live Mongo inspection") from error
    client: Any = MongoClient(mongo_uri, serverSelectionTimeoutMS=3000)
    try:
        collection = client[database_name][collection_name]
        cursor = collection.find({}, limit=max(sample_limit, 1))
        documents: list[dict[str, Any]] = []
        for document in cursor:
            normalized = dict(document)
            if "_id" in normalized:
                normalized["id"] = str(normalized.pop("_id"))
            documents.append(normalized)
        return documents
    finally:
        client.close()


def _observation_from_payload(
    asset_id: str,
    payload: Any,
    plugin_id: str,
    fallback_collection: str = "users",
) -> Observation | None:
    if isinstance(payload, dict) and "fields" in payload:
        collection_name = str(payload.get("collection_name", fallback_collection))
        fields = []
        for item in payload.get("fields", []):
            if not isinstance(item, dict):
                continue
            name = str(item.get("name", "")).strip()
            inferred_type = str(item.get("type", "unknown"))
            evidence = tuple(str(value) for value in item.get("examples", [])[:3])
            if not name:
                continue
            fields.append(
                ObservationField(
                    name=name,
                    inferred_type=inferred_type,
                    fingerprint=_fingerprint(name, inferred_type, evidence),
                    evidence=evidence,
                )
            )
        if not fields:
            return None
        return Observation(
            asset_id=asset_id,
            collection_name=collection_name,
            fields=tuple(sorted(fields, key=lambda field: field.name)),
            sample_count=int(payload.get("sample_count", max(len(fields), 1))),
            source_plugin=plugin_id,
            metadata={"mode": "schema"},
        )
    if isinstance(payload, list):
        documents = [item for item in payload if isinstance(item, dict)]
        if not documents:
            return None
        by_field: dict[str, list[Any]] = {}
        for document in documents:
            for key, value in document.items():
                by_field.setdefault(str(key), []).append(value)
        fields = []
        for name, values in sorted(by_field.items()):
            evidence = tuple(_stringify(value) for value in values[:3])
            inferred_type = _infer_type(values)
            fields.append(
                ObservationField(
                    name=name,
                    inferred_type=inferred_type,
                    fingerprint=_fingerprint(name, inferred_type, evidence),
                    evidence=evidence,
                )
            )
        return Observation(
            asset_id=asset_id,
            collection_name=fallback_collection,
            fields=tuple(fields),
            sample_count=len(documents),
            source_plugin=plugin_id,
            metadata={"mode": "samples"},
        )
    return None


def _fingerprint(name: str, inferred_type: str, evidence: tuple[str, ...]) -> str:
    digest = hashlib.sha256()
    digest.update(name.encode("utf-8"))
    digest.update(b":")
    digest.update(inferred_type.encode("utf-8"))
    for item in evidence:
        digest.update(b":")
        digest.update(item.encode("utf-8"))
    return digest.hexdigest()


def _infer_type(values: list[Any]) -> str:
    if not values:
        return "unknown"
    first = values[0]
    if isinstance(first, bool):
        return "boolean"
    if isinstance(first, int):
        return "integer"
    if isinstance(first, float):
        return "number"
    if isinstance(first, dict):
        return "object"
    if isinstance(first, list):
        return "array"
    if first is None:
        return "null"
    return "string"


def _stringify(value: Any) -> str:
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True)
    return str(value)


def _write_proxy_policy(
    config: AppConfig,
    action: RemediationAction,
) -> dict[str, str]:
    pii_fields = tuple(
        field for field in action.verification_details.get("pii_fields", "").split(",") if field
    )
    payload = {
        "operations": {
            "write_user": {
                "enabled": True,
                "target": {
                    "kind": "mongo",
                    "database": config.mongo_database,
                    "collection": config.mongo_collection,
                    "vault_collection": "pseudonymization_vault",
                },
                "request_transforms": [
                    {"field": field, "action": "pseudonymize"} for field in pii_fields
                ],
                "response_restore_fields": list(pii_fields),
            },
            "read_user": {
                "enabled": True,
                "target": {
                    "kind": "mongo",
                    "database": config.mongo_database,
                    "collection": config.mongo_collection,
                    "vault_collection": "pseudonymization_vault",
                },
                "request_transforms": [],
                "response_restore_fields": list(pii_fields),
            },
            "list_users": {
                "enabled": True,
                "target": {
                    "kind": "mongo",
                    "database": config.mongo_database,
                    "collection": config.mongo_collection,
                    "vault_collection": "pseudonymization_vault",
                },
                "request_transforms": [],
                "response_restore_fields": list(pii_fields),
            },
        }
    }
    config.proxy_config_path.parent.mkdir(parents=True, exist_ok=True)
    config.proxy_config_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return {
        "proxy_config_path": str(config.proxy_config_path),
        "proxy_pii_fields": ",".join(pii_fields),
    }


def _read_current_proxy_fields(config: AppConfig) -> tuple[str, ...]:
    if not config.proxy_config_path.exists():
        return ()
    payload = json.loads(config.proxy_config_path.read_text(encoding="utf-8"))
    if "operations" in payload and isinstance(payload["operations"], dict):
        operation = payload["operations"].get("write_user", {})
        if isinstance(operation, dict):
            transforms = operation.get("request_transforms", [])
            if isinstance(transforms, list):
                return tuple(
                    sorted(
                        {
                            str(item.get("field", "")).strip()
                            for item in transforms
                            if isinstance(item, dict)
                            and str(item.get("action", "")).strip().lower() == "pseudonymize"
                            and str(item.get("field", "")).strip()
                        }
                    )
                )
    legacy_fields = payload.get("pseudonymized_fields", [])
    if isinstance(legacy_fields, list):
        return tuple(sorted({str(field).strip() for field in legacy_fields if str(field).strip()}))
    return ()


def _read_current_route(config: AppConfig) -> str | None:
    if config.demo_config_path is None or not config.demo_config_path.exists():
        return None
    if config.demo_config_format == "json":
        payload = json.loads(config.demo_config_path.read_text(encoding="utf-8"))
        return (
            str(payload.get(config.demo_config_key)) if config.demo_config_key in payload else None
        )
    if config.demo_config_format == "env":
        for line in config.demo_config_path.read_text(encoding="utf-8").splitlines():
            if not line or "=" not in line:
                continue
            key, _, value = line.partition("=")
            if key.strip() == config.demo_config_key:
                return value.strip()
    raise ValueError(f"unsupported demo config format: {config.demo_config_format}")


def _write_route(config: AppConfig, desired_value: str | None) -> dict[str, str]:
    if config.demo_config_path is None:
        raise ValueError("demo config path is required for apply mode")
    if desired_value is None:
        raise ValueError("desired route value is required")
    config.demo_config_path.parent.mkdir(parents=True, exist_ok=True)
    if config.demo_config_format == "json":
        payload: dict[str, Any] = {}
        if config.demo_config_path.exists():
            payload = json.loads(config.demo_config_path.read_text(encoding="utf-8"))
        payload[config.demo_config_key] = desired_value
        config.demo_config_path.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return {"config_path": str(config.demo_config_path), "config_format": "json"}
    if config.demo_config_format == "env":
        entries: dict[str, str] = {}
        if config.demo_config_path.exists():
            for line in config.demo_config_path.read_text(encoding="utf-8").splitlines():
                if "=" not in line:
                    continue
                key, _, value = line.partition("=")
                entries[key.strip()] = value.strip()
        entries[config.demo_config_key] = desired_value
        lines = [f"{key}={value}" for key, value in sorted(entries.items())]
        config.demo_config_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return {"config_path": str(config.demo_config_path), "config_format": "env"}
    raise ValueError(f"unsupported demo config format: {config.demo_config_format}")


def _verify_route(config: AppConfig) -> dict[str, str]:
    verification: dict[str, str] = {}
    current_value = _read_current_route(config)
    if current_value is not None:
        verification["config_route"] = current_value
    if config.verify_url:
        for attempt in range(1, 11):
            try:
                with urllib.request.urlopen(config.verify_url) as response:
                    payload = json.loads(response.read().decode("utf-8"))
                verification["verify_status"] = "ok"
                verification["verify_attempts"] = str(attempt)
                if config.verify_route_key and config.verify_expected_value:
                    observed = payload
                    for part in config.verify_route_key.split("."):
                        if not isinstance(observed, dict):
                            observed = None
                            break
                        observed = observed.get(part)
                    verification["verify_observed_value"] = _stringify(observed)
                    verification["verify_match"] = str(
                        observed == config.verify_expected_value
                    ).lower()
                break
            except (urllib.error.URLError, http.client.RemoteDisconnected) as error:
                verification["verify_status"] = f"error:{error}"
                verification["verify_attempts"] = str(attempt)
                if attempt == 10:
                    break
                time.sleep(1)
    return verification
