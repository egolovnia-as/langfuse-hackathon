from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

from demo_proxy.repository import MongoProxyRepository


@patch("demo_proxy.repository.MongoClient")
def test_proxy_repository_initializes_internal_helpers(mock_client: MagicMock) -> None:
    repository = MongoProxyRepository(
        mongo_uri="mongodb://mongo:27017",
        database_name="demo_users",
        config_path=Path("demo/config/runtime/proxy-config.json"),
        secret_salt="demo-proxy-salt",
    )

    assert repository._config_loader.config_path.name == "proxy-config.json"
    assert repository._client is mock_client.return_value
