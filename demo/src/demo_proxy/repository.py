from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from demo_common.pseudonymization import FieldPseudonymizer, VaultEntry
from demo_common.runtime_config import (
    ProxyFieldConfigLoader,
    ProxyOperationConfig,
    ProxyTargetConfig,
)
from pymongo import MongoClient
from pymongo.collection import Collection


def _normalize_document(document: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(document)
    if "_id" in normalized:
        normalized["id"] = str(normalized.pop("_id"))
    return normalized


@dataclass(slots=True)
class MongoProxyRepository:
    mongo_uri: str
    database_name: str
    config_path: Path
    secret_salt: str
    user_collection_name: str = "users"
    vault_collection_name: str = "pseudonymization_vault"
    _client: MongoClient[dict[str, Any]] = field(init=False, repr=False)
    _config_loader: ProxyFieldConfigLoader = field(init=False, repr=False)
    _pseudonymizer: FieldPseudonymizer = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._client = MongoClient(self.mongo_uri)
        self._config_loader = ProxyFieldConfigLoader(self.config_path)
        self._pseudonymizer = FieldPseudonymizer(self.secret_salt)

    @property
    def _user_collection(self) -> Collection[dict[str, Any]]:
        return self._client[self.database_name][self.user_collection_name]

    @property
    def _vault_collection(self) -> Collection[dict[str, Any]]:
        return self._client[self.database_name][self.vault_collection_name]

    def list_users(self) -> list[dict[str, Any]]:
        operation = self._operation("list_users")
        cursor = self._user_collection_for(operation.target).find({}, sort=[("created_at", 1)])
        return [
            self._restore_document(_normalize_document(document), operation) for document in cursor
        ]

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        operation = self._operation("read_user")
        document = self._user_collection_for(operation.target).find_one({"_id": user_id})
        if document is None:
            return None
        return self._restore_document(_normalize_document(document), operation)

    def create_user(self, payload: dict[str, Any]) -> dict[str, Any]:
        write_operation = self._operation("write_user")
        read_operation = self._operation("read_user")
        document = dict(payload)
        document.setdefault("id", f"usr-{uuid4().hex[:12]}")
        document.setdefault("created_at", datetime.now(UTC).isoformat())
        prepared_document = self._prepare_document(document, write_operation)
        mongo_document = dict(prepared_document)
        mongo_document["_id"] = mongo_document.pop("id")
        self._user_collection_for(write_operation.target).insert_one(mongo_document)
        return self._restore_document(prepared_document, read_operation)

    def update_user(self, user_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        write_operation = self._operation("write_user")
        read_operation = self._operation("read_user")
        existing_document = self.get_user(user_id)
        if existing_document is None:
            return None
        updated_document = dict(existing_document)
        updated_document.update(payload)
        prepared_document = self._prepare_document(updated_document, write_operation)
        mongo_document = dict(prepared_document)
        mongo_document["_id"] = mongo_document.pop("id")
        self._user_collection_for(write_operation.target).replace_one(
            {"_id": user_id},
            mongo_document,
        )
        return self._restore_document(prepared_document, read_operation)

    def delete_user(self, user_id: str) -> bool:
        operation = self._operation("write_user")
        result = self._user_collection_for(operation.target).delete_one({"_id": user_id})
        return result.deleted_count > 0

    def current_config(self) -> dict[str, Any]:
        config = self._config_loader.load()
        return {
            "pseudonymized_fields": list(config.pseudonymized_fields),
            "operations": config.to_payload()["operations"],
        }

    def _prepare_document(
        self,
        document: dict[str, Any],
        operation: ProxyOperationConfig,
    ) -> dict[str, Any]:
        prepared_document = dict(document)
        vault_entries: list[VaultEntry] = []
        pseudonymize_fields = tuple(
            rule.field for rule in operation.request_transforms if rule.action == "pseudonymize"
        )
        if pseudonymize_fields:
            prepared_document, vault_entries = self._pseudonymizer.pseudonymize_document(
                document=prepared_document,
                fields=pseudonymize_fields,
            )
        for rule in operation.request_transforms:
            if rule.action == "anonymize":
                prepared_document = self._pseudonymizer.anonymize_document(
                    document=prepared_document,
                    fields=(rule.field,),
                    replacement=rule.replacement or "[ANONYMIZED]",
                )
                continue
            if rule.action == "drop":
                prepared_document.pop(rule.field, None)
        self._store_vault_entries(vault_entries, operation.target)
        return prepared_document

    def _restore_document(
        self,
        document: dict[str, Any],
        operation: ProxyOperationConfig,
    ) -> dict[str, Any]:
        return self._pseudonymizer.restore_document(
            document=document,
            fields=operation.response_restore_fields,
            resolve_token=lambda token: self._lookup_token(token, operation.target),
        )

    def _store_vault_entries(
        self,
        vault_entries: list[VaultEntry],
        target: ProxyTargetConfig,
    ) -> None:
        vault_collection = self._vault_collection_for(target)
        for entry in vault_entries:
            vault_collection.replace_one(
                {"_id": entry.token},
                {
                    "_id": entry.token,
                    "field_name": entry.field_name,
                    "raw_value": entry.raw_value,
                },
                upsert=True,
            )

    def _lookup_token(self, token: str, target: ProxyTargetConfig) -> str | None:
        entry = self._vault_collection_for(target).find_one({"_id": token})
        if entry is None:
            return None
        raw_value = entry.get("raw_value")
        return raw_value if isinstance(raw_value, str) else None

    def _operation(self, name: str) -> ProxyOperationConfig:
        return self._config_loader.load().operation(name)

    def _user_collection_for(self, target: ProxyTargetConfig) -> Collection[dict[str, Any]]:
        return self._client[target.database][target.collection]

    def _vault_collection_for(self, target: ProxyTargetConfig) -> Collection[dict[str, Any]]:
        return self._client[target.database][target.vault_collection]
