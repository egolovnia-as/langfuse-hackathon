from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from pymongo import MongoClient
from pymongo.collection import Collection
from pymongo.errors import PyMongoError


def _load_seed_data(data_path: Path) -> list[dict[str, Any]]:
    payload = json.loads(data_path.read_text(encoding="utf-8"))
    return [dict(item) for item in payload]


def _get_collection() -> Collection[dict[str, Any]]:
    mongo_uri = os.getenv("SEED_MONGO_URI", "mongodb://mongo:27017")
    database_name = os.getenv("SEED_MONGO_DB", "demo_users")
    client = MongoClient(mongo_uri)
    return client[database_name]["users"]


def _wait_for_collection(
    max_attempts: int = 20, delay_seconds: float = 1.0
) -> Collection[dict[str, Any]]:
    last_error: Exception | None = None
    for _ in range(max_attempts):
        try:
            collection = _get_collection()
            collection.database.command("ping")
            return collection
        except PyMongoError as error:
            last_error = error
            time.sleep(delay_seconds)
    if last_error is not None:
        raise last_error
    raise RuntimeError("MongoDB was not reachable")


def main() -> None:
    data_path = Path(os.getenv("SEED_DATA_PATH", "/app/seed/users.json"))
    collection = _wait_for_collection()
    for user in _load_seed_data(data_path):
        document = dict(user)
        document["_id"] = document.pop("id")
        collection.replace_one({"_id": document["_id"]}, document, upsert=True)


if __name__ == "__main__":
    main()
