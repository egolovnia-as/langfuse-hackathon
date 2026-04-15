# langfuse-hack

Vertical-slice bootstrap for an agentic data protection service. The repo now contains:
- a shared protection-agent runtime under `src/protection_agent`
- a CLI entrypoint and a FastAPI HTTP service under `src/protection_agent/cli.py` and `src/protection_agent/app.py`
- a Docker Compose demo environment with `demo-api`, `mongo`, `pseudonymization-proxy`, and `demo-seed`
- SQLite-backed state and decision logging for significant implementation and remediation choices

## Current Scope
- The agent inventories a predefined demo API, MongoDB, and pseudonymization proxy.
- The agent analyzes persisted data surfaces, classifies fields as `pii` or `non-sensitive`, and plans or applies a bounded reroute remediation.
- The deterministic classifier can optionally ask an OpenAI-compatible ChatGPT model to upgrade bounded findings from `non-sensitive` to `pii`. Downgrades stay disallowed, and failures fall back to the deterministic result.
- The protection-agent runtime can emit Langfuse traces for full runs, stage spans, and OpenAI generations when the standard `LANGFUSE_*` environment variables are configured.
- The first remediation path rewrites `demo/config/runtime/demo-api.env` to switch the API from direct Mongo access to proxy-mediated access, then optionally restarts `demo-api`.
- Significant decisions and tried options are persisted in SQLite and should also be reflected in docs when they affect operator workflow.

## Subagent Policy
- Prefer the main thread plus one coding worker for most heavy implementation work.
- Use up to two extra workers only for exploration, checks, or straightforward integration tasks.
- Use at most one exploration worker, on `gpt-5.4 mini`.
- Use coding workers on `gpt-5.4` with `high` reasoning.
- Re-check this policy before spawning workers and adjust the worker mix to the actual task instead of blindly maximizing parallelism.

## Quick Start
1. Verify the real tool paths before using them.
2. Verify that Python `3.13` is available on the machine.
3. Create the repo-local virtual environment with `uv`.
4. Install the development dependencies into `./.venv`.
5. Bring up the demo environment.
6. Run the local protection-agent service or CLI against the demo stack.
7. Prefer the demo script for an end-to-end proof that the route switch and pseudonymized write both work.

Example workflow after verifying paths:

```bash
UV_BIN="$(command -v uv)"
PYTHON313_BIN="$(command -v python3.13)"
"$UV_BIN" venv --python "$PYTHON313_BIN" .venv
./.venv/bin/python --version
"$UV_BIN" sync --group dev
./.venv/bin/pytest
./.venv/bin/mypy src tests
./.venv/bin/ruff check .
/bin/sh -lc 'set -a && . ./.env && set +a && ./.venv/bin/uvicorn protection_agent.app:create_app --factory --host 127.0.0.1 --port 8010'
/opt/homebrew/bin/docker compose config
/opt/homebrew/bin/docker compose up --build -d mongo pseudonymization-proxy demo-api demo-seed
set -a
. ./.env
set +a
./.venv/bin/protection-agent run --json
```

Do not copy those commands blindly. Confirm that the resolved paths and command help output match the local machine first.

## Demo Wiring
- `demo-api` listens on `http://127.0.0.1:8000` and starts in `DEMO_DATA_MODE=direct`.
- `pseudonymization-proxy` listens on `http://127.0.0.1:8001`.
- `protection-agent` is served locally at `http://127.0.0.1:8010` and is not part of `docker compose` yet.
- The service exposes `GET /health`, `GET /config`, and `POST /runs`.
- `GET /config` returns the effective runtime config without exposing the LLM or Langfuse secrets.
- Mongo is exposed on `mongodb://127.0.0.1:27017`, database `demo_users`, collection `users`.
- The agent reads the API schema from `http://127.0.0.1:8000/openapi.json`.
- The agent samples persisted Mongo documents directly when `PROTECTION_AGENT_MONGO_SAMPLE_SOURCE` is unset.
- The agent only plans a reroute when the observed PII-derived proxy policy or the API route mode is out of date.
- The agent applies the demo reroute by editing `demo/config/runtime/demo-api.env`, setting `DEMO_DATA_MODE=proxy`, and then recreating `demo-api` with `docker compose up -d --force-recreate --no-deps demo-api` if `PROTECTION_AGENT_REMEDIATION_MODE=apply`.
- If `LANGFUSE_PUBLIC_KEY`, `LANGFUSE_SECRET_KEY`, and `LANGFUSE_BASE_URL` are set, the app traces end-to-end runs in Langfuse.

## Environment Configuration
- Copy `.env.example` to `.env` and fill in the keys you need for the current run mode.
- `PROTECTION_AGENT_*` variables control the runtime, remediation behavior, and demo integration points.
- `PROTECTION_AGENT_LLM_MODE=assist` enables bounded upgrade-only review through the configured OpenAI-compatible ChatGPT model.
- `LANGFUSE_*` variables enable Langfuse tracing for end-to-end runs and nested spans.

## Demo Script
Run the end-to-end demo flow with:

```bash
./scripts/run-demo-agent-flow.sh
```

What it does:
- restores the demo runtime config to a direct-write baseline
- starts the Docker demo stack
- resets the demo Mongo database and reseeds the baseline users
- starts the local `protection-agent` service on `127.0.0.1:8010`
- prints the demo API config and raw Mongo contents before remediation
- calls `POST /runs` with `{"remediation_mode":"apply"}`
- triggers `POST /demo/trigger-write`
- prints the service view, raw Mongo `users`, and `pseudonymization_vault` contents after the change

Notes:
- the script expects `.env` to exist and uses the same variables as the rest of the repo
- it resets the demo Mongo database and rewrites `demo/config/runtime/demo-api.env` plus `demo/config/runtime/proxy-config.json` to a baseline before running
- it is the preferred smoke test because it shows the before-state, the remediation action, and the resulting pseudonymized raw write in one run

## Tooling Defaults
- Python version: `3.13`
- Environment manager: `uv`
- Virtual environment: `./.venv`
- Typed application code under `src/`
- Linting: `ruff`
- Type checking: `mypy`
- Tests: `pytest`, `pytest-asyncio`, `pytest-cov`
- Container-backed integration tests: `testcontainers`
- Generated Python cache artifacts such as `__pycache__/` and `*.pyc` are local-only and should not be committed.

## Decision Log
### Decision: use `uv` with a repo-local `.venv`
- Context: the repo is greenfield and needs a fast, explicit bootstrap path.
- Options considered: `uv`, `poetry`, plain `venv` plus manual `pip`.
- Options tried:
  - `/opt/homebrew/bin/uv --help`: did not work on this machine because that path does not exist.
  - `/Users/evgenii.golovnia/.local/bin/uv --help`: worked and confirmed `uv` is installed outside `/opt/homebrew/bin`.
  - `/opt/homebrew/bin/python3.13 --version`: worked and reported `3.13.11`.
- Final decision: configure the repo for `uv` and Python `3.13`, but require future workers to resolve the actual local binary path before running commands.
- Why: it matches the repo requirements without assuming the install location of `uv` or the active Python interpreter.

### Decision: keep tooling config in dedicated top-level files
- Context: bootstrap work is limited to a small set of repo-level files, and parallel workers may start adding source code immediately.
- Options considered: centralize everything in `pyproject.toml` or keep dedicated config files for test, lint, and type tooling.
- Options tried: none in-repo. This was a design choice for lower merge friction.
- Final decision: keep `pytest.ini`, `mypy.ini`, and `ruff.toml` as separate files.
- Why: it reduces coupling, keeps each tool explicit, and makes parallel edits safer in an active repo.

### Decision: keep the first agent remediation bounded to demo reroute
- Context: the first vertical slice needs a real end-to-end remediation without attempting broad schema surgery.
- Options considered: observe only, emit a patch only, or auto-apply a bounded reroute through the proxy.
- Options tried:
  - `docker compose --help`: worked and confirmed the restart flow can be scripted with a narrow service target.
  - `docker compose restart --help`: worked and confirmed `demo-api` can be restarted without assuming unsupported flags.
- Final implementation note: `restart` is not sufficient for `env_file` changes because Compose does not reload container environment on a plain restart. Use `docker compose up -d --force-recreate --no-deps demo-api` for the demo reroute path instead.
- Final decision: apply only the reroute to proxy configuration in the demo slice, and keep broader schema changes out of scope for now.
- Why: it demonstrates real agent control over the environment while keeping the blast radius narrow and auditable.

### Decision: prefer main thread plus one heavy worker
- Context: the initial implementation used three coding workers, which landed quickly but created extra integration work in a greenfield repo.
- Options considered: keep three heavy coding workers, centralize heavy lifting in the main thread plus one worker, or avoid workers entirely.
- Options tried:
  - Three parallel coding workers: worked for rapid scaffolding, but increased cross-slice reconciliation work.
  - One mini exploration worker for targeted review: worked and produced a focused patch list without expanding write contention.
- Final decision: prefer the main thread plus one heavy worker, and reserve up to two extra workers for exploration, checks, or straightforward integration tasks.
- Why: it keeps throughput high while reducing avoidable merge friction in early-stage implementation.
