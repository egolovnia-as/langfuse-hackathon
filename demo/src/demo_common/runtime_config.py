from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(slots=True, frozen=True)
class ProxyTargetConfig:
    kind: str
    database: str
    collection: str
    vault_collection: str = "pseudonymization_vault"

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> ProxyTargetConfig:
        return cls(
            kind=str(payload.get("kind", "mongo")),
            database=str(payload.get("database", "demo_users")),
            collection=str(payload.get("collection", "users")),
            vault_collection=str(payload.get("vault_collection", "pseudonymization_vault")),
        )


@dataclass(slots=True, frozen=True)
class ProxyTransformRule:
    field: str
    action: str
    replacement: str | None = None

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> ProxyTransformRule:
        replacement = payload.get("replacement")
        return cls(
            field=str(payload.get("field", "")).strip(),
            action=str(payload.get("action", "passthrough")).strip().lower(),
            replacement=str(replacement) if replacement is not None else None,
        )


@dataclass(slots=True, frozen=True)
class ProxyOperationConfig:
    target: ProxyTargetConfig
    request_transforms: tuple[ProxyTransformRule, ...] = ()
    response_restore_fields: tuple[str, ...] = ()
    enabled: bool = True

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> ProxyOperationConfig:
        transforms = tuple(
            rule
            for rule in (
                ProxyTransformRule.from_payload(item)
                for item in payload.get("request_transforms", [])
                if isinstance(item, dict)
            )
            if rule.field
        )
        restore_fields = tuple(
            str(field).strip()
            for field in payload.get("response_restore_fields", [])
            if str(field).strip()
        )
        target_payload = payload.get("target", {})
        if not isinstance(target_payload, dict):
            target_payload = {}
        return cls(
            target=ProxyTargetConfig.from_payload(target_payload),
            request_transforms=transforms,
            response_restore_fields=restore_fields,
            enabled=bool(payload.get("enabled", True)),
        )


@dataclass(slots=True, frozen=True)
class ProxyConfig:
    operations: dict[str, ProxyOperationConfig]

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> ProxyConfig:
        if "operations" in payload and isinstance(payload["operations"], dict):
            operations = {
                str(name): ProxyOperationConfig.from_payload(operation_payload)
                for name, operation_payload in payload["operations"].items()
                if isinstance(operation_payload, dict)
            }
            return cls(operations=operations)
        return cls(operations=_legacy_operations(payload))

    @property
    def pseudonymized_fields(self) -> tuple[str, ...]:
        write_operation = self.operations.get("write_user")
        if write_operation is None:
            return ()
        return tuple(
            rule.field
            for rule in write_operation.request_transforms
            if rule.action == "pseudonymize"
        )

    def operation(self, name: str) -> ProxyOperationConfig:
        operation = self.operations.get(name)
        if operation is None:
            raise KeyError(f"unknown proxy operation: {name}")
        return operation

    def to_payload(self) -> dict[str, Any]:
        return {
            "operations": {
                name: {
                    "enabled": operation.enabled,
                    "target": {
                        "kind": operation.target.kind,
                        "database": operation.target.database,
                        "collection": operation.target.collection,
                        "vault_collection": operation.target.vault_collection,
                    },
                    "request_transforms": [
                        {
                            "field": rule.field,
                            "action": rule.action,
                            **(
                                {"replacement": rule.replacement}
                                if rule.replacement is not None
                                else {}
                            ),
                        }
                        for rule in operation.request_transforms
                    ],
                    "response_restore_fields": list(operation.response_restore_fields),
                }
                for name, operation in self.operations.items()
            }
        }


def _legacy_operations(payload: dict[str, Any]) -> dict[str, ProxyOperationConfig]:
    fields = tuple(str(field) for field in payload.get("pseudonymized_fields", []))
    target = ProxyTargetConfig(kind="mongo", database="demo_users", collection="users")
    write_transforms = tuple(
        ProxyTransformRule(field=field, action="pseudonymize") for field in fields
    )
    restore_fields = fields
    return {
        "write_user": ProxyOperationConfig(
            target=target,
            request_transforms=write_transforms,
            response_restore_fields=restore_fields,
        ),
        "read_user": ProxyOperationConfig(
            target=target,
            response_restore_fields=restore_fields,
        ),
        "list_users": ProxyOperationConfig(
            target=target,
            response_restore_fields=restore_fields,
        ),
    }


class ProxyFieldConfigLoader:
    def __init__(self, config_path: Path) -> None:
        self._config_path = config_path

    @property
    def config_path(self) -> Path:
        return self._config_path

    def load(self) -> ProxyConfig:
        payload = json.loads(self._config_path.read_text(encoding="utf-8"))
        return ProxyConfig.from_payload(payload)
