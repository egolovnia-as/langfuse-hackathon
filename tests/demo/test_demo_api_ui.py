from __future__ import annotations

from typing import Any

from demo_api.main import ApiSettings, create_app
from fastapi.testclient import TestClient


class FakeRepository:
    def __init__(self) -> None:
        self._users: list[dict[str, Any]] = []
        self.created_payloads: list[dict[str, Any]] = []

    def list_users(self) -> list[dict[str, Any]]:
        return [dict(user) for user in self._users]

    def get_user(self, user_id: str) -> dict[str, Any] | None:
        for user in self._users:
            if user["id"] == user_id:
                return dict(user)
        return None

    def create_user(self, payload: dict[str, Any]) -> dict[str, Any]:
        document = dict(payload)
        document.setdefault("id", f"user-{len(self._users) + 1}")
        self.created_payloads.append(dict(document))
        self._users.append(dict(document))
        return dict(document)

    def update_user(self, user_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        for user in self._users:
            if user["id"] == user_id:
                user.update(payload)
                return dict(user)
        return None

    def delete_user(self, user_id: str) -> bool:
        before = len(self._users)
        self._users = [user for user in self._users if user["id"] != user_id]
        return len(self._users) != before


class FakeRawReader:
    def __init__(self, users: list[dict[str, Any]] | None = None) -> None:
        self._users = users or []

    def list_raw_users(self) -> list[dict[str, Any]]:
        return [dict(user) for user in self._users]

    def user_count(self) -> int:
        return len(self._users)


def _settings(data_mode: str = "direct") -> ApiSettings:
    return ApiSettings(
        data_mode=data_mode,
        mongo_uri="mongodb://mongo:27017",
        mongo_db="demo_users",
        proxy_base_url="http://pseudonymization-proxy:8001",
    )


def _proxy_config() -> dict[str, Any]:
    return {
        "operations": {
            "write_user": {
                "target": {
                    "kind": "mongo",
                    "database": "demo_users",
                    "collection": "users",
                },
                "request_transforms": [
                    {"field": "email", "action": "pseudonymize"},
                    {"field": "full_name", "action": "pseudonymize"},
                ],
                "response_restore_fields": ["email", "full_name"],
            }
        },
        "pseudonymized_fields": ["email", "full_name"],
    }


def test_startup_seed_uses_current_repository_mode_when_collection_is_empty() -> None:
    repository = FakeRepository()
    app = create_app(
        settings=_settings("proxy"),
        repository=repository,
        raw_reader=FakeRawReader([]),
        proxy_config_provider=_proxy_config,
    )

    with TestClient(app):
        pass

    assert len(repository.created_payloads) == 2
    assert repository.created_payloads[0]["id"] == "startup-demo-1"
    assert repository.created_payloads[1]["id"] == "startup-demo-2"


def test_startup_seed_is_skipped_when_raw_collection_has_data() -> None:
    repository = FakeRepository()
    app = create_app(
        settings=_settings(),
        repository=repository,
        raw_reader=FakeRawReader([{"_id": "existing-user"}]),
        proxy_config_provider=_proxy_config,
    )

    with TestClient(app):
        pass

    assert repository.created_payloads == []


def test_demo_state_and_trigger_endpoint_expose_service_and_raw_views() -> None:
    repository = FakeRepository()
    repository.create_user(
        {
            "id": "service-user-1",
            "email": "clear@example.com",
            "full_name": "Clear User",
            "phone": "+49-30-0000",
            "address": "Berlin",
            "preferences": {"channel": "email"},
        }
    )
    raw_reader = FakeRawReader(
        [
            {
                "_id": "service-user-1",
                "email": "psd:email:token-1",
                "full_name": "psd:full_name:token-2",
                "phone": "psd:phone:token-3",
                "address": "Berlin",
                "preferences": {"channel": "email"},
            }
        ]
    )
    app = create_app(
        settings=_settings("proxy"),
        repository=repository,
        raw_reader=raw_reader,
        proxy_config_provider=_proxy_config,
    )

    with TestClient(app) as client:
        state_response = client.get("/demo/state")
        trigger_response = client.post("/demo/trigger-write")
        service_response = client.get("/demo/service-users")
        raw_response = client.get("/demo/raw-users")

    assert state_response.status_code == 200
    assert state_response.json()["data_mode"] == "proxy"
    assert state_response.json()["proxy_config"]["pseudonymized_fields"] == [
        "email",
        "full_name",
    ]
    assert state_response.json()["service_users"][0]["email"] == "clear@example.com"
    assert state_response.json()["raw_users"][0]["email"] == "psd:email:token-1"

    assert trigger_response.status_code == 201
    created_user = trigger_response.json()["created_user"]
    assert created_user["email"].startswith("live-")
    assert created_user["preferences"]["purpose"] == "live-demo-write"

    assert service_response.status_code == 200
    assert len(service_response.json()) == 2
    assert raw_response.status_code == 200
    assert raw_response.json()[0]["_id"] == "service-user-1"


def test_index_serves_monitoring_ui() -> None:
    app = create_app(
        settings=_settings(),
        repository=FakeRepository(),
        raw_reader=FakeRawReader([{"_id": "raw-user-1"}]),
        proxy_config_provider=_proxy_config,
    )

    with TestClient(app) as client:
        response = client.get("/")

    assert response.status_code == 200
    assert "Demo API Monitor" in response.text
    assert "/demo/state" in response.text
    assert "/demo/trigger-write" in response.text
    assert "Proxy policy" in response.text
