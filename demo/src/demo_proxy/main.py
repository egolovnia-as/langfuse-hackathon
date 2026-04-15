from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from fastapi import FastAPI, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from demo_proxy.repository import MongoProxyRepository


@dataclass(slots=True, frozen=True)
class ProxySettings:
    mongo_uri: str
    mongo_db: str
    config_path: Path
    secret_salt: str

    @classmethod
    def from_env(cls) -> ProxySettings:
        return cls(
            mongo_uri=os.getenv("PROXY_MONGO_URI", "mongodb://mongo:27017"),
            mongo_db=os.getenv("PROXY_MONGO_DB", "demo_users"),
            config_path=Path(os.getenv("PROXY_CONFIG_PATH", "/app/runtime/proxy-config.json")),
            secret_salt=os.getenv("PROXY_SECRET_SALT", "demo-proxy-salt"),
        )


class ProxyUserCreateRequest(BaseModel):
    id: str | None = None
    email: str
    full_name: str
    phone: str
    address: str
    created_at: str | None = None
    preferences: dict[str, Any] = Field(default_factory=dict)


class ProxyUserUpdateRequest(BaseModel):
    email: str | None = None
    full_name: str | None = None
    phone: str | None = None
    address: str | None = None
    preferences: dict[str, Any] | None = None


def _get_repository(request: Request) -> MongoProxyRepository:
    return cast(MongoProxyRepository, request.app.state.repository)


def create_app() -> FastAPI:
    settings = ProxySettings.from_env()
    app = FastAPI(title="pseudonymization-proxy", version="0.1.0")
    app.state.settings = settings
    app.state.repository = MongoProxyRepository(
        mongo_uri=settings.mongo_uri,
        database_name=settings.mongo_db,
        config_path=settings.config_path,
        secret_salt=settings.secret_salt,
    )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/proxy/config")
    def config(request: Request) -> dict[str, Any]:
        repository = _get_repository(request)
        return repository.current_config()

    @app.get("/proxy/users")
    def list_users(request: Request) -> list[dict[str, Any]]:
        repository = _get_repository(request)
        return repository.list_users()

    @app.get("/proxy/users/{user_id}")
    def get_user(user_id: str, request: Request) -> dict[str, Any]:
        repository = _get_repository(request)
        user = repository.get_user(user_id)
        if user is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        return user

    @app.post("/proxy/users", status_code=status.HTTP_201_CREATED)
    def create_user(payload: ProxyUserCreateRequest, request: Request) -> dict[str, Any]:
        repository = _get_repository(request)
        return repository.create_user(payload.model_dump(exclude_none=True))

    @app.put("/proxy/users/{user_id}")
    def update_user(
        user_id: str, payload: ProxyUserUpdateRequest, request: Request
    ) -> dict[str, Any]:
        repository = _get_repository(request)
        user = repository.update_user(
            user_id,
            payload.model_dump(exclude_none=True),
        )
        if user is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        return user

    @app.delete("/proxy/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_user(user_id: str, request: Request) -> Response:
        repository = _get_repository(request)
        deleted = repository.delete_user(user_id)
        if not deleted:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return app
