from __future__ import annotations

import argparse
import json
import sys
from typing import TextIO

from protection_agent.config import AppConfig
from protection_agent.payloads import report_to_payload
from protection_agent.runtime import ProtectionAgentRuntime
from protection_agent.tracing import flush_traces


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="protection-agent")
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_parser = subparsers.add_parser("run")
    run_parser.add_argument("--json", action="store_true", dest="emit_json")
    return parser


def main(
    argv: list[str] | None = None, *, stdout: TextIO | None = None, stderr: TextIO | None = None
) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "run":
        parser.error(f"unsupported command: {args.command}")
    config = AppConfig.from_env()
    report = ProtectionAgentRuntime(config).run_once(trigger_source="cli")
    if args.emit_json:
        out.write(json.dumps(report_to_payload(report), indent=2, sort_keys=True) + "\n")
    else:
        out.write(
            f"run_id={report.run_id} status={report.status.value} "
            f"assets={len(report.assets)} observations={len(report.observations)} "
            f"findings={len(report.findings)} actions={len(report.actions)}\n"
        )
    if report.error:
        err.write(report.error + "\n")
    flush_traces(config)
    return 0 if report.error is None else 1
