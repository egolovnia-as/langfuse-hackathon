from __future__ import annotations

import os
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, cast
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from demo_api.repository import (
    MongoUserCollectionReader,
    MongoUserRepository,
    ProxyUserRepository,
    RawUserReader,
    UserRepository,
)


@dataclass(slots=True, frozen=True)
class ApiSettings:
    data_mode: str
    mongo_uri: str
    mongo_db: str
    proxy_base_url: str

    @classmethod
    def from_env(cls) -> ApiSettings:
        return cls(
            data_mode=os.getenv("DEMO_DATA_MODE", "direct").strip().lower(),
            mongo_uri=os.getenv("DEMO_MONGO_URI", "mongodb://mongo:27017"),
            mongo_db=os.getenv("DEMO_MONGO_DB", "demo_users"),
            proxy_base_url=os.getenv("DEMO_PROXY_BASE_URL", "http://pseudonymization-proxy:8001"),
        )


class UserCreateRequest(BaseModel):
    id: str | None = None
    email: str
    full_name: str
    phone: str
    address: str
    created_at: str | None = None
    preferences: dict[str, Any] = Field(default_factory=dict)


class UserUpdateRequest(BaseModel):
    email: str | None = None
    full_name: str | None = None
    phone: str | None = None
    address: str | None = None
    preferences: dict[str, Any] | None = None


@dataclass(slots=True, frozen=True)
class DemoSeedTemplate:
    full_name: str
    email: str
    phone: str
    address: str
    preferences: dict[str, Any]


DEMO_STARTUP_USERS: tuple[DemoSeedTemplate, ...] = (
    DemoSeedTemplate(
        full_name="Alice Example",
        email="alice@example.com",
        phone="+49-170-000-1001",
        address="Alexanderplatz 1, Berlin",
        preferences={"language": "de", "channel": "email"},
    ),
    DemoSeedTemplate(
        full_name="Bob Example",
        email="bob@example.com",
        phone="+49-170-000-1002",
        address="Rue de la Loi 12, Brussels",
        preferences={"language": "fr", "channel": "sms"},
    ),
)


def _build_trigger_user() -> dict[str, Any]:
    suffix = uuid4().hex[:8]
    return {
        "email": f"live-{suffix}@example.com",
        "full_name": f"Live Demo {suffix}",
        "phone": f"+49-30-{suffix[:4]}-{suffix[4:]}",
        "address": f"Demo Street {suffix[:4]}, Berlin",
        "preferences": {
            "channel": "email",
            "purpose": "live-demo-write",
            "triggered_at": datetime.now(UTC).isoformat(),
        },
    }


def _build_startup_users() -> list[dict[str, Any]]:
    users: list[dict[str, Any]] = []
    for index, template in enumerate(DEMO_STARTUP_USERS, start=1):
        users.append(
            {
                "id": f"startup-demo-{index}",
                "email": template.email,
                "full_name": template.full_name,
                "phone": template.phone,
                "address": template.address,
                "preferences": dict(template.preferences),
            }
        )
    return users


def build_repository(settings: ApiSettings) -> UserRepository:
    if settings.data_mode == "proxy":
        return ProxyUserRepository(base_url=settings.proxy_base_url)
    return MongoUserRepository(
        mongo_uri=settings.mongo_uri,
        database_name=settings.mongo_db,
    )


def build_raw_reader(settings: ApiSettings) -> MongoUserCollectionReader:
    return MongoUserCollectionReader(
        mongo_uri=settings.mongo_uri,
        database_name=settings.mongo_db,
    )


def _get_repository(request: Request) -> UserRepository:
    return cast(UserRepository, request.app.state.repository)


def _get_raw_reader(request: Request) -> RawUserReader:
    return cast(RawUserReader, request.app.state.raw_reader)


def _render_ui() -> str:
    return """<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Demo API Monitor</title>
    <style>
      body {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        margin: 0;
        background: #0b1020;
        color: #ecf2ff;
      }
      main {
        max-width: 1200px;
        margin: 0 auto;
        padding: 24px;
      }
      .hero {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
        gap: 16px;
        margin-bottom: 24px;
      }
      .card {
        background: rgba(12, 24, 54, 0.9);
        border: 1px solid rgba(124, 161, 255, 0.35);
        border-radius: 14px;
        padding: 16px;
        box-shadow: 0 12px 40px rgba(0, 0, 0, 0.25);
      }
      .actions {
        display: flex;
        gap: 12px;
        flex-wrap: wrap;
        margin-bottom: 24px;
      }
      button {
        border: 0;
        border-radius: 999px;
        padding: 10px 16px;
        cursor: pointer;
        background: #8ee3a3;
        color: #05110a;
        font-weight: 700;
      }
      button.secondary {
        background: #8cb6ff;
        color: #08101f;
      }
      .grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
        gap: 16px;
      }
      pre {
        margin: 0;
        white-space: pre-wrap;
        word-break: break-word;
        font-size: 12px;
        line-height: 1.5;
      }
      .muted {
        color: #a9b7d7;
      }
      .ok {
        color: #8ee3a3;
      }
      .warn {
        color: #ffd479;
      }
    </style>
  </head>
  <body>
    <main>
      <h1>Demo API Monitor</h1>
      <p class="muted">
        This page compares what the service sees with what Mongo stores. After the agent reroutes
        writes through the proxy, new trigger writes should stay readable in the service view while
        the raw Mongo view shows pseudonymized fields.
      </p>
      <section class="hero">
        <div class="card">
          <div class="muted">Current mode</div>
          <div id="mode" class="ok">loading</div>
        </div>
        <div class="card">
          <div class="muted">Service users</div>
          <div id="service-count">0</div>
        </div>
        <div class="card">
          <div class="muted">Raw Mongo documents</div>
          <div id="raw-count">0</div>
        </div>
        <div class="card">
          <div class="muted">Last refresh</div>
          <div id="last-refresh">never</div>
        </div>
      </section>
      <section class="actions">
        <button id="trigger-write">Trigger demo seed write</button>
        <button id="refresh" class="secondary">Refresh now</button>
      </section>
      <section class="grid">
        <div class="card">
          <h2>Service view</h2>
          <p class="muted">Uses the API repository in its current mode.</p>
          <pre id="service-users">[]</pre>
        </div>
        <div class="card">
          <h2>Raw Mongo view</h2>
          <p class="muted">Reads the `users` collection directly from Mongo.</p>
          <pre id="raw-users">[]</pre>
        </div>
        <div class="card">
          <h2>Proxy policy</h2>
          <p class="muted">Shows which fields are transformed and where proxy writes are routed.</p>
          <pre id="proxy-config">{}</pre>
        </div>
      </section>
      <section class="card" style="margin-top: 16px;">
        <h2>Last trigger result</h2>
        <pre id="trigger-result">{}</pre>
      </section>
    </main>
    <script>
      async function refreshState() {
        const response = await fetch('/demo/state');
        const payload = await response.json();
        document.getElementById('mode').textContent = payload.data_mode;
        document.getElementById('service-count').textContent = String(payload.service_users.length);
        document.getElementById('raw-count').textContent = String(payload.raw_users.length);
        document.getElementById('last-refresh').textContent = new Date().toLocaleTimeString();
        document.getElementById('service-users').textContent = JSON.stringify(payload.service_users, null, 2);
        document.getElementById('raw-users').textContent = JSON.stringify(payload.raw_users, null, 2);
        document.getElementById('proxy-config').textContent = JSON.stringify(payload.proxy_config, null, 2);
      }

      async function triggerWrite() {
        const response = await fetch('/demo/trigger-write', { method: 'POST' });
        const payload = await response.json();
        document.getElementById('trigger-result').textContent = JSON.stringify(payload, null, 2);
        await refreshState();
      }

      document.getElementById('refresh').addEventListener('click', refreshState);
      document.getElementById('trigger-write').addEventListener('click', triggerWrite);
      refreshState();
      window.setInterval(refreshState, 3000);
    </script>
  </body>
</html>
"""


def _fetch_proxy_config(settings: ApiSettings) -> dict[str, Any]:
    try:
        with httpx.Client(base_url=settings.proxy_base_url, timeout=2.0) as client:
            response = client.get("/proxy/config")
            response.raise_for_status()
            payload = response.json()
    except httpx.HTTPError as error:
        return {"status": "unavailable", "error": str(error)}
    if isinstance(payload, dict):
        return payload
    return {"status": "unexpected-payload", "payload": payload}


def _seed_startup_data(app: FastAPI) -> None:
    reader = cast(MongoUserCollectionReader, app.state.raw_reader)
    if reader.user_count() > 0:
        return
    demo_repository = cast(UserRepository, app.state.repository)
    for user in _build_startup_users():
        demo_repository.create_user(user)


def create_app(
    settings: ApiSettings | None = None,
    repository: UserRepository | None = None,
    raw_reader: RawUserReader | None = None,
    proxy_config_provider: Callable[[], dict[str, Any]] | None = None,
) -> FastAPI:
    settings = settings or ApiSettings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        _seed_startup_data(app)
        yield

    app = FastAPI(title="demo-api", version="0.1.0", lifespan=lifespan)
    app.state.settings = settings
    app.state.repository = repository or build_repository(settings)
    app.state.raw_reader = raw_reader or build_raw_reader(settings)
    app.state.proxy_config_provider = proxy_config_provider or (
        lambda: _fetch_proxy_config(settings)
    )

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return _render_ui()

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": settings.data_mode}

    @app.get("/config")
    def config() -> dict[str, str]:
        return {
            "data_mode": settings.data_mode,
            "mongo_db": settings.mongo_db,
            "proxy_base_url": settings.proxy_base_url,
        }

    @app.get("/demo/service-users")
    def demo_service_users(request: Request) -> list[dict[str, Any]]:
        repository = _get_repository(request)
        return repository.list_users()

    @app.get("/demo/raw-users")
    def demo_raw_users(request: Request) -> list[dict[str, Any]]:
        raw_reader = _get_raw_reader(request)
        return raw_reader.list_raw_users()

    @app.get("/demo/state")
    def demo_state(request: Request) -> dict[str, Any]:
        repository = _get_repository(request)
        raw_reader = _get_raw_reader(request)
        proxy_config_provider = cast(
            Callable[[], dict[str, Any]], request.app.state.proxy_config_provider
        )
        return {
            "data_mode": settings.data_mode,
            "proxy_config": proxy_config_provider(),
            "service_users": repository.list_users(),
            "raw_users": raw_reader.list_raw_users(),
        }

    @app.post("/demo/trigger-write", status_code=status.HTTP_201_CREATED)
    def trigger_write(request: Request) -> dict[str, Any]:
        repository = _get_repository(request)
        created_user = repository.create_user(_build_trigger_user())
        return {
            "message": "Sensitive demo user written through current repository mode.",
            "data_mode": settings.data_mode,
            "created_user": created_user,
        }

    @app.post("/demo/seed", status_code=status.HTTP_201_CREATED)
    def trigger_seed(request: Request) -> dict[str, Any]:
        return trigger_write(request)

    @app.get("/users")
    def list_users(request: Request) -> list[dict[str, Any]]:
        repository = _get_repository(request)
        return repository.list_users()

    @app.get("/users/{user_id}")
    def get_user(user_id: str, request: Request) -> dict[str, Any]:
        repository = _get_repository(request)
        user = repository.get_user(user_id)
        if user is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        return user

    @app.post("/users", status_code=status.HTTP_201_CREATED)
    def create_user(payload: UserCreateRequest, request: Request) -> dict[str, Any]:
        repository = _get_repository(request)
        return repository.create_user(payload.model_dump(exclude_none=True))

    @app.put("/users/{user_id}")
    def update_user(user_id: str, payload: UserUpdateRequest, request: Request) -> dict[str, Any]:
        repository = _get_repository(request)
        user = repository.update_user(
            user_id,
            payload.model_dump(exclude_none=True),
        )
        if user is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        return user

    @app.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_user(user_id: str, request: Request) -> Response:
        repository = _get_repository(request)
        deleted = repository.delete_user(user_id)
        if not deleted:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return app
