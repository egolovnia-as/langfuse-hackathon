#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

ENV_FILE="${ENV_FILE:-$ROOT_DIR/.env}"
if [[ ! -f "$ENV_FILE" ]]; then
  echo "Missing env file: $ENV_FILE" >&2
  echo "Create .env first or set ENV_FILE=/path/to/env" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

RAW_RESTART_COMMAND_JSON="$(sed -n 's/^PROTECTION_AGENT_RESTART_COMMAND_JSON=//p' "$ENV_FILE")"
if [[ -n "$RAW_RESTART_COMMAND_JSON" ]]; then
  export PROTECTION_AGENT_RESTART_COMMAND_JSON="$RAW_RESTART_COMMAND_JSON"
fi

DOCKER_BIN="${DOCKER_BIN:-$(command -v docker)}"
PYTHON_BIN="${PYTHON_BIN:-$ROOT_DIR/.venv/bin/python}"
UVICORN_BIN="${UVICORN_BIN:-$ROOT_DIR/.venv/bin/uvicorn}"
CURL_BIN="${CURL_BIN:-$(command -v curl)}"

if [[ ! -x "$DOCKER_BIN" ]]; then
  echo "docker binary not found: $DOCKER_BIN" >&2
  exit 1
fi

if [[ ! -x "$PYTHON_BIN" ]]; then
  echo "python binary not found: $PYTHON_BIN" >&2
  exit 1
fi

if [[ ! -x "$UVICORN_BIN" ]]; then
  echo "uvicorn binary not found: $UVICORN_BIN" >&2
  exit 1
fi

if [[ -z "${CURL_BIN:-}" ]]; then
  echo "curl not found" >&2
  exit 1
fi

AGENT_PID=""
AGENT_LOG="$ROOT_DIR/.protection-agent/demo-agent.log"

cleanup() {
  if [[ -n "$AGENT_PID" ]] && kill -0 "$AGENT_PID" 2>/dev/null; then
    kill "$AGENT_PID" 2>/dev/null || true
    wait "$AGENT_PID" 2>/dev/null || true
  fi
}

trap cleanup EXIT

print_header() {
  printf '\n=== %s ===\n' "$1"
}

pretty_json() {
  "$PYTHON_BIN" -m json.tool
}

wait_for_http() {
  local url="$1"
  local label="$2"
  local attempts="${3:-60}"
  local delay_seconds="${4:-1}"

  for ((attempt = 1; attempt <= attempts; attempt += 1)); do
    if "$CURL_BIN" --silent --show-error --fail "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep "$delay_seconds"
  done

  echo "Timed out waiting for $label at $url" >&2
  return 1
}

wait_for_seed_documents() {
  local collection_name="$1"
  local minimum_count="${2:-1}"
  local attempts="${3:-30}"

  for ((attempt = 1; attempt <= attempts; attempt += 1)); do
    local count
    count="$("$PYTHON_BIN" - "$PROTECTION_AGENT_MONGO_URI" "$PROTECTION_AGENT_MONGO_DATABASE" "$collection_name" <<'PY'
from __future__ import annotations

import sys
from typing import Any

from pymongo import MongoClient

mongo_uri, database_name, collection_name = sys.argv[1], sys.argv[2], sys.argv[3]
client: MongoClient[dict[str, Any]] = MongoClient(mongo_uri, serverSelectionTimeoutMS=5000)
try:
    count = client[database_name][collection_name].count_documents({})
    print(count)
finally:
    client.close()
PY
)"
    if [[ "$count" -ge "$minimum_count" ]]; then
      return 0
    fi
    sleep 1
  done

  echo "Timed out waiting for at least $minimum_count documents in $collection_name" >&2
  return 1
}

mongo_eval() {
  local code="$1"
  "$PYTHON_BIN" - "$PROTECTION_AGENT_MONGO_URI" "$PROTECTION_AGENT_MONGO_DATABASE" "$code" <<'PY'
from __future__ import annotations

import json
import sys
from typing import Any

from pymongo import MongoClient

mongo_uri, database_name, expression = sys.argv[1], sys.argv[2], sys.argv[3]
client: MongoClient[dict[str, Any]] = MongoClient(mongo_uri, serverSelectionTimeoutMS=5000)
try:
    database = client[database_name]
    namespace: dict[str, Any] = {"db": database}
    exec(expression, {}, namespace)
finally:
    client.close()
PY
}

reset_runtime_config() {
  print_header "Resetting Runtime Config"

  cat > "$ROOT_DIR/demo/config/runtime/demo-api.env" <<EOF
DEMO_DATA_MODE=direct
DEMO_MONGO_DB=demo_users
DEMO_MONGO_URI=mongodb://mongo:27017
DEMO_PROXY_BASE_URL=http://pseudonymization-proxy:8001
EOF

  cat > "$ROOT_DIR/demo/config/runtime/proxy-config.json" <<'EOF'
{
  "operations": {
    "list_users": {
      "enabled": true,
      "request_transforms": [],
      "response_restore_fields": [],
      "target": {
        "collection": "users",
        "database": "demo_users",
        "kind": "mongo",
        "vault_collection": "pseudonymization_vault"
      }
    },
    "read_user": {
      "enabled": true,
      "request_transforms": [],
      "response_restore_fields": [],
      "target": {
        "collection": "users",
        "database": "demo_users",
        "kind": "mongo",
        "vault_collection": "pseudonymization_vault"
      }
    },
    "write_user": {
      "enabled": true,
      "request_transforms": [],
      "response_restore_fields": [],
      "target": {
        "collection": "users",
        "database": "demo_users",
        "kind": "mongo",
        "vault_collection": "pseudonymization_vault"
      }
    }
  }
}
EOF

  cat "$ROOT_DIR/demo/config/runtime/demo-api.env"
  printf '\n'
  pretty_json < "$ROOT_DIR/demo/config/runtime/proxy-config.json"
}

reset_demo_database() {
  print_header "Resetting Demo Database"
  "$DOCKER_BIN" compose up -d mongo

  "$PYTHON_BIN" - "$PROTECTION_AGENT_MONGO_URI" "$PROTECTION_AGENT_MONGO_DATABASE" <<'PY'
from __future__ import annotations

import sys
import time
from typing import Any

from pymongo import MongoClient
from pymongo.errors import PyMongoError

mongo_uri, database_name = sys.argv[1], sys.argv[2]
last_error: Exception | None = None
for _ in range(30):
    try:
        client: MongoClient[dict[str, Any]] = MongoClient(mongo_uri, serverSelectionTimeoutMS=2000)
        try:
            client.admin.command("ping")
            client.drop_database(database_name)
            break
        finally:
            client.close()
    except PyMongoError as error:
        last_error = error
        time.sleep(1)
else:
    raise RuntimeError(f"Mongo did not become ready: {last_error}")
PY

  "$DOCKER_BIN" compose up -d pseudonymization-proxy demo-api demo-seed
}

print_mongo_collection() {
  local collection_name="$1"
  print_header "Mongo ${collection_name}"
  "$PYTHON_BIN" - "$PROTECTION_AGENT_MONGO_URI" "$PROTECTION_AGENT_MONGO_DATABASE" "$collection_name" <<'PY'
from __future__ import annotations

import json
import sys
from typing import Any

from pymongo import MongoClient

mongo_uri, database_name, collection_name = sys.argv[1], sys.argv[2], sys.argv[3]
client: MongoClient[dict[str, Any]] = MongoClient(mongo_uri, serverSelectionTimeoutMS=5000)
try:
    collection = client[database_name][collection_name]
    documents = list(collection.find({}, sort=[("created_at", 1), ("_id", 1)]))
    normalized: list[dict[str, Any]] = []
    for document in documents:
        item = dict(document)
        if "_id" in item:
            item["_id"] = str(item["_id"])
        normalized.append(item)
    print(json.dumps(normalized, indent=2, sort_keys=True))
finally:
    client.close()
PY
}

print_url_json() {
  local url="$1"
  local label="$2"
  print_header "$label"
  "$CURL_BIN" --silent --show-error --fail "$url" | pretty_json
}

post_url_json() {
  local url="$1"
  local label="$2"
  local payload="${3:-}"
  print_header "$label"
  if [[ -n "$payload" ]]; then
    "$CURL_BIN" --silent --show-error --fail \
      -H "content-type: application/json" \
      -d "$payload" \
      "$url" | pretty_json
  else
    "$CURL_BIN" --silent --show-error --fail \
      -X POST \
      "$url" | pretty_json
  fi
}

start_agent_service() {
  print_header "Starting Protection Agent Service"
  mkdir -p "$(dirname "$AGENT_LOG")"
  : > "$AGENT_LOG"
  "$UVICORN_BIN" protection_agent.app:create_app \
    --factory \
    --host 127.0.0.1 \
    --port 8010 \
    --env-file "$ENV_FILE" \
    >"$AGENT_LOG" 2>&1 &
  AGENT_PID="$!"
  wait_for_http "http://127.0.0.1:8010/health" "protection-agent"
  echo "protection-agent pid=$AGENT_PID"
}

main() {
  reset_runtime_config
  reset_demo_database

  wait_for_http "http://127.0.0.1:8000/health" "demo-api"
  wait_for_http "http://127.0.0.1:8001/health" "pseudonymization-proxy"
  wait_for_seed_documents "users" 2
  start_agent_service

  print_url_json "http://127.0.0.1:8000/config" "Demo API Config Before Agent Run"
  print_mongo_collection "users"
  print_url_json "http://127.0.0.1:8000/demo/state" "Demo State Before Agent Run"

  post_url_json \
    "http://127.0.0.1:8010/runs" \
    "Protection Agent Run Report" \
    '{"remediation_mode":"apply"}'

  wait_for_http "http://127.0.0.1:8000/health" "demo-api after remediation"
  print_url_json "http://127.0.0.1:8000/config" "Demo API Config After Agent Run"

  post_url_json "http://127.0.0.1:8000/demo/trigger-write" "Trigger Sensitive Write"
  print_url_json "http://127.0.0.1:8000/demo/state" "Demo State After Trigger Write"
  print_mongo_collection "users"
  print_mongo_collection "pseudonymization_vault"

  print_header "Done"
  echo "Demo flow completed."
  echo "Agent logs: $AGENT_LOG"
}

main "$@"
