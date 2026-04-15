# Next Steps

This file is the restart handoff for the next implementation session.

## Current State
- The repo already contains a working deterministic protection pipeline under `src/protection_agent`.
- The demo stack already contains:
  - `demo-api`
  - `mongo`
  - `pseudonymization-proxy`
  - `demo-seed`
- The demo API now has a simple monitoring UI and demo endpoints for inspecting service-view data vs raw Mongo data.
- The proxy contract was expanded from a flat `pseudonymized_fields` list to an operation-based config in `demo/config/runtime/proxy-config.json`.
- The current protection logic is still not a true LLM-backed agent service. It is a deterministic orchestrator with a CLI entrypoint.

## Important Verified Facts
- `uv` is installed at `/Users/evgenii.golovnia/.local/bin/uv`.
- Python `3.13` is available at `/opt/homebrew/bin/python3.13`.
- `docker` is available at `/opt/homebrew/bin/docker`.
- `rg` is available at `/Users/evgenii.golovnia/.nvm/versions/node/v24.11.1/lib/node_modules/@openai/codex/node_modules/@openai/codex-darwin-arm64/vendor/aarch64-apple-darwin/path/rg`.
- Local Codex CLI is installed at `/Users/evgenii.golovnia/.nvm/versions/node/v24.11.1/bin/codex`.

## Auth State
- `codex login status` reported `Logged in using ChatGPT`.
- Local auth is not currently set up as API-key auth.
- No local evidence was found that the CLI is targeting project `proj_lC50osd3asEwOFsnUbHeSatj`.
- `~/.codex/auth.json` showed:
  - `auth_mode: "chatgpt"`
  - access token present
  - `project_id: null`
  - no configured API key
- A switch to `codex login --with-api-key` was started but not completed.
- Do not assume ChatGPT auth implies project-scoped API usage.

## Partially Started LLM Work
These files were added as the beginning of a shared runtime plus LLM-assisted path, but they were not fully integrated or verified:
- `src/protection_agent/runtime.py`
- `src/protection_agent/payloads.py`
- `src/protection_agent/llm.py`

These files need review before continuing:
- confirm the API surface and imports
- integrate them into the actual runtime flow
- add tests before relying on them

## Recommended Direction
Use a deterministic core plus optional LLM assist.

That means:
- deterministic inventory, observation, and baseline classification still run first
- the LLM is only allowed to review and upgrade bounded classification decisions
- the LLM must not write config files directly
- remediation still acts only on the final classified `pii` fields
- deterministic fallback must be used if LLM auth, transport, or parsing fails

## What To Build Next
1. Finish auth and project wiring.
- Set up API-key auth cleanly for the OpenAI/Codex path that will actually be used.
- Confirm how project `proj_lC50osd3asEwOFsnUbHeSatj` is selected in the chosen runtime.
- Add explicit config fields for:
  - `PROTECTION_AGENT_LLM_MODE`
  - `PROTECTION_AGENT_LLM_API_BASE_URL`
  - `PROTECTION_AGENT_LLM_API_KEY`
  - `PROTECTION_AGENT_LLM_MODEL`
  - `PROTECTION_AGENT_LLM_PROJECT_ID` if the selected client supports it

2. Turn `protection_agent` into a real service.
- Add `src/protection_agent/app.py` with FastAPI.
- Expose at least:
  - `POST /runs`
  - `GET /health`
  - `GET /config`
- Keep the current CLI, but make it delegate to a shared runtime/service layer instead of owning orchestration directly.

3. Finish the shared runtime split.
- Keep `Orchestrator` as the deterministic execution core.
- Move shared execution into a reusable runtime/service class.
- Have CLI and HTTP both call the same runtime entrypoint.

4. Integrate the LLM decision layer.
- Put the LLM behind a strict interface.
- First cut should allow only `non-sensitive -> pii` upgrades.
- Do not allow LLM downgrades.
- Require structured output and deterministic fallback.

5. Remove dependence on container recreation for the demo route switch.
- Stop treating API route mode as container startup state only.
- Move the API route mode to a mounted runtime config file if possible.
- Make the demo API resolve direct/proxy mode dynamically so the agent service can reconfigure it live.

6. Add the protection-agent service to Compose.
- Add a `protection-agent` container.
- Mount runtime state and config files.
- Expose an HTTP port.
- Keep the CLI as a local trigger, but allow UI and HTTP-triggered runs too.

7. Connect the UI to the agent service.
- Add a trigger in the demo UI for `POST /runs`.
- Show:
  - latest run status
  - detected PII fields
  - applied remediation
  - active proxy policy

8. Update docs after the service refactor.
- README still describes the system primarily as a CLI-triggered agent.
- Update it to reflect:
  - service plus CLI trigger
  - deterministic core plus optional LLM assist
  - explicit proxy contract
  - live reconfiguration preference over restart where feasible

9. Re-run the full verification set.
- `./.venv/bin/ruff check .`
- `./.venv/bin/mypy src tests`
- `./.venv/bin/pytest`
- then run a live Compose demo proving:
  - startup seeds cleartext records
  - the agent run changes policy/routing
  - the next demo write is pseudonymized in raw Mongo
  - the service view still restores readable values

## Concrete First Commands For The Next Session
Do not assume these paths remain valid. Re-check them first.

```bash
command -v codex
/Users/evgenii.golovnia/.nvm/versions/node/v24.11.1/bin/codex login status
command -v uv
command -v python3.13
command -v docker
./.venv/bin/pytest
./.venv/bin/mypy src tests
./.venv/bin/ruff check .
```

## Design Notes To Preserve
- Prefer the main thread plus one heavy worker.
- Use at most one exploration worker.
- Keep extra workers for exploration, checks, or narrow integration only.
- Always document:
  - options considered
  - options tried
  - what worked
  - what did not work
  - final decision and why
- The proxy must stay restrained. Do not pseudonymize everything blindly. Only fields classified as `pii` should be transformed by default.
