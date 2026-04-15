from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol
from uuid import uuid4

import httpx
from pymongo import MongoClient
from pymongo.collection import Collection


def _json_safe_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _json_safe_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_safe_value(item) for item in value]
    if isinstance(value, tuple):
        return [_json_safe_value(item) for item in value]
    if value is None or isinstance(value, str | int | float | bool):
        return value
    return str(value)


def _normalize_document(document: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(document)
    if "_id" in normalized:
        normalized["id"] = str(normalized.pop("_id"))
    return normalized


def _default_user_document(payload: dict[str, Any]) -> dict[str, Any]:
    document = dict(payload)
    document.setdefault("id", f"usr-{uuid4().hex[:12]}")
    document.setdefault("created_at", datetime.now(UTC).isoformat())
    return document


class UserRepository(Protocol):
    def list_users(self) -> list[dict[str, Any]]: ...

    def get_user(self, user_id: str) -> dict[str, Any] | None: ...

    def create_user(self, payload: dict[str, Any]) -> dict[str, Any]: ...

    def update_user(self, user_id: str, payload: dict[str, Any]) -> dict[str, Any] | None: ...

    def delete_user(self, user_id: str) -> bool: ...


class RawUserReader(Protocol):
    def list_raw_users(self) -> list[dict[str, Any]]: ...

    def user_count(self) -> int: ...


@dataclass(slots=True)
class MongoUserRepository:
    mongo_uri: str
    database_name: str
    collection_name: str = "users"

    @property
    def _collection(self) -> Collection[dict[str, Any]]:
        client: MongoClient[dict[str, Any]] = MongoClient(self.mongo_uri)
        return client[self.database_name][self.collection_name]

    def list_users(self) -> list[dict[str, Any]]:
        cursor = self._collection.find({}, sort=[("created_at", 1)])
        return [_normalize_document(document) for document in cursor]

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        document = self._collection.find_one({"_id": user_id})
        return _normalize_document(document) if document is not None else None

    def create_user(self, payload: dict[str, Any]) -> dict[str, Any]:
        document = _default_user_document(payload)
        mongo_document = dict(document)
        mongo_document["_id"] = mongo_document.pop("id")
        self._collection.insert_one(mongo_document)
        return document

    def update_user(self, user_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        existing_document = self._collection.find_one({"_id": user_id})
        if existing_document is None:
            return None
        normalized = _normalize_document(existing_document)
        normalized.update(payload)
        mongo_document = dict(normalized)
        mongo_document["_id"] = mongo_document.pop("id")
        self._collection.replace_one({"_id": user_id}, mongo_document)
        return normalized

    def delete_user(self, user_id: str) -> bool:
        result = self._collection.delete_one({"_id": user_id})
        return result.deleted_count > 0


@dataclass(slots=True)
class MongoUserCollectionReader:
    mongo_uri: str
    database_name: str
    collection_name: str = "users"

    @property
    def _collection(self) -> Collection[dict[str, Any]]:
        client: MongoClient[dict[str, Any]] = MongoClient(self.mongo_uri)
        return client[self.database_name][self.collection_name]

    def list_raw_users(self) -> list[dict[str, Any]]:
        cursor = self._collection.find({}, sort=[("created_at", 1)])
        return [_json_safe_value(dict(document)) for document in cursor]

    def user_count(self) -> int:
        return int(self._collection.count_documents({}))


@dataclass(slots=True)
class ProxyUserRepository:
    base_url: str
    timeout_seconds: float = 5.0

    def list_users(self) -> list[dict[str, Any]]:
        with httpx.Client(base_url=self.base_url, timeout=self.timeout_seconds) as client:
            response = client.get("/proxy/users")
            response.raise_for_status()
            return list(response.json())

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        with httpx.Client(base_url=self.base_url, timeout=self.timeout_seconds) as client:
            response = client.get(f"/proxy/users/{user_id}")
            if response.status_code == 404:
                return None
            response.raise_for_status()
            return dict(response.json())

    def create_user(self, payload: dict[str, Any]) -> dict[str, Any]:
        with httpx.Client(base_url=self.base_url, timeout=self.timeout_seconds) as client:
            response = client.post("/proxy/users", json=payload)
            response.raise_for_status()
            return dict(response.json())

    def update_user(self, user_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        with httpx.Client(base_url=self.base_url, timeout=self.timeout_seconds) as client:
            response = client.put(f"/proxy/users/{user_id}", json=payload)
            if response.status_code == 404:
                return None
            response.raise_for_status()
            return dict(response.json())

    def delete_user(self, user_id: str) -> bool:
        with httpx.Client(base_url=self.base_url, timeout=self.timeout_seconds) as client:
            response = client.delete(f"/proxy/users/{user_id}")
            if response.status_code == 404:
                return False
            response.raise_for_status()
            return True
