# Repo Agent Instructions

## Operating Mode
- Be direct and concise.
- Treat the repo as a shared workspace. Do not revert or overwrite changes you did not make.
- Start each new implementation session by reading `NEXT_STEPS.md` if it exists, then confirm whether the repo state still matches that handoff note.
- Before substantial work, analyze the broad scope, identify up to three tasks that can run in parallel, and delegate at most three subworkers.
- Prefer the main thread plus one coding worker for heavy implementation work.
- Use up to two extra workers only for exploration, checks, or straightforward integration tasks when parallelism is clearly useful.
- Re-evaluate worker configuration before each phase. Default to the main thread plus one heavy worker, and add sidecar workers only when the integration cost stays low.
- Use at most one exploration worker. Exploration workers stay on `gpt-5.4 mini`.
- Coding workers use `gpt-5.4` with `high` reasoning.
- Keep each worker narrowly scoped. Every worker report must include:
  - task boundary
  - options tried
  - what worked
  - what did not work
  - recommended decision

## Required Engineering Defaults
- Python is the primary language.
- Use Python `3.13` only.
- Use a repo-local virtual environment at `./.venv`.
- Use `uv` to manage the environment and dependencies.
- Keep code typed. Prefer strict static checking.
- Do not add docstrings. Use `#` comments only when the code is not clear on its own.
- Do not make extraneous changes.

## Command and Tooling Safety
- Never assume a CLI, API, or SDK behaves as expected. Verify usage first with `--help`, local docs, or source code before relying on flags, commands, or response shapes.
- Never assume your `PATH` matches the user's environment.
- Resolve the concrete binary path before use. Typical examples may include `/opt/homebrew/bin/uv` or `/opt/homebrew/bin/docker`, but verify with `/usr/bin/which`, `command -v`, or equivalent first.
- For repo-local Python commands, prefer `./.venv/bin/python`, `./.venv/bin/pytest`, `./.venv/bin/mypy`, and `./.venv/bin/ruff`.
- If a command is missing, document what path or invocation was tried and what failed before switching approaches.

## Decision Logging
- Always document significant decisions.
- When evaluating multiple options, always document:
  - the options considered
  - the options actually tried
  - whether each tried option worked
  - the final decision and why it was chosen
- Keep factual observations separate from decisions and separate from applied changes.
- If the repo does not yet have a dedicated decision log subsystem, record decisions in the task deliverable or the nearest project document until one exists.

## Large File Handling
- When reading large files, use chunked reads with explicit `offset` and `limit`, and record those values in your notes or report.
- When writing or rewriting large files, split the work into chunks and document the chunk boundaries you used.

## Collaboration Rules
- Accommodate parallel changes from other workers.
- Prefer additive edits over large rewrites when the repo is active.
- If repo state is ambiguous or a change would affect another worker's likely area, stop and ask.
- If anything important is unclear, ask the user and propose a reasonable default.

## Bootstrap Expectations
- Validate Python `3.13` availability before creating or refreshing `./.venv`.
- Validate `uv` availability before using it.
- Prefer a `src/` layout for application code.
- Keep top-level tooling config in checked-in files so new workers get the same defaults immediately.
