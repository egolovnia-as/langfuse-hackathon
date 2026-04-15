from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path

from protection_agent.models import (
    ActionStatus,
    Asset,
    Classification,
    Finding,
    Observation,
    ObservationField,
    RemediationAction,
    RunStatus,
)


class StateStore:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(str(self._path))
        self._connection.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        self._connection.close()

    def _init_schema(self) -> None:
        self._connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                completed_at TEXT,
                error TEXT
            );
            CREATE TABLE IF NOT EXISTS assets (
                run_id TEXT NOT NULL,
                asset_id TEXT NOT NULL,
                asset_type TEXT NOT NULL,
                name TEXT NOT NULL,
                endpoint TEXT,
                metadata_json TEXT NOT NULL,
                PRIMARY KEY (run_id, asset_id)
            );
            CREATE TABLE IF NOT EXISTS observations (
                run_id TEXT NOT NULL,
                asset_id TEXT NOT NULL,
                collection_name TEXT NOT NULL,
                field_name TEXT NOT NULL,
                inferred_type TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                sample_count INTEGER NOT NULL,
                source_plugin TEXT NOT NULL,
                metadata_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_observations_asset_field
                ON observations(asset_id, collection_name, field_name, fingerprint);
            CREATE TABLE IF NOT EXISTS findings (
                run_id TEXT NOT NULL,
                asset_id TEXT NOT NULL,
                collection_name TEXT NOT NULL,
                field_name TEXT NOT NULL,
                classification TEXT NOT NULL,
                confidence REAL NOT NULL,
                policy_basis TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                is_new INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS remediation_actions (
                run_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                target_asset_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                description TEXT NOT NULL,
                config_path TEXT,
                config_format TEXT,
                config_key TEXT,
                previous_value TEXT,
                desired_value TEXT,
                status TEXT NOT NULL,
                verification_json TEXT NOT NULL,
                PRIMARY KEY (run_id, action_id)
            );
            CREATE TABLE IF NOT EXISTS decision_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT NOT NULL,
                stage TEXT NOT NULL,
                subject TEXT NOT NULL,
                options_considered_json TEXT NOT NULL,
                options_tried_json TEXT NOT NULL,
                worked_json TEXT NOT NULL,
                did_not_work_json TEXT NOT NULL,
                decision TEXT NOT NULL,
                rationale TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            """
        )
        self._connection.commit()

    def create_run(self) -> str:
        run_id = str(uuid.uuid4())
        self._connection.execute(
            "INSERT INTO runs (run_id, status) VALUES (?, ?)",
            (run_id, RunStatus.STARTED.value),
        )
        self._connection.commit()
        return run_id

    def complete_run(self, run_id: str, status: RunStatus, error: str | None = None) -> None:
        self._connection.execute(
            """
            UPDATE runs
            SET status = ?, completed_at = CURRENT_TIMESTAMP, error = ?
            WHERE run_id = ?
            """,
            (status.value, error, run_id),
        )
        self._connection.commit()

    def insert_assets(self, run_id: str, assets: tuple[Asset, ...]) -> None:
        self._connection.executemany(
            """
            INSERT INTO assets (run_id, asset_id, asset_type, name, endpoint, metadata_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    run_id,
                    asset.asset_id,
                    asset.asset_type.value,
                    asset.name,
                    asset.endpoint,
                    json.dumps(asset.metadata, sort_keys=True),
                )
                for asset in assets
            ],
        )
        self._connection.commit()

    def insert_observations(self, run_id: str, observations: tuple[Observation, ...]) -> None:
        rows: list[tuple[str, str, str, str, str, str, str, int, str, str]] = []
        for observation in observations:
            metadata_json = json.dumps(observation.metadata, sort_keys=True)
            for field in observation.fields:
                rows.append(
                    (
                        run_id,
                        observation.asset_id,
                        observation.collection_name,
                        field.name,
                        field.inferred_type,
                        field.fingerprint,
                        json.dumps(field.evidence),
                        observation.sample_count,
                        observation.source_plugin,
                        metadata_json,
                    )
                )
        self._connection.executemany(
            """
            INSERT INTO observations (
                run_id, asset_id, collection_name, field_name, inferred_type, fingerprint,
                evidence_json, sample_count, source_plugin, metadata_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        self._connection.commit()

    def insert_findings(self, run_id: str, findings: tuple[Finding, ...]) -> None:
        self._connection.executemany(
            """
            INSERT INTO findings (
                run_id, asset_id, collection_name, field_name, classification,
                confidence, policy_basis, evidence_json, is_new
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    run_id,
                    finding.asset_id,
                    finding.collection_name,
                    finding.field_name,
                    finding.classification.value,
                    finding.confidence,
                    finding.policy_basis,
                    json.dumps(finding.evidence),
                    int(finding.is_new),
                )
                for finding in findings
            ],
        )
        self._connection.commit()

    def insert_actions(self, run_id: str, actions: tuple[RemediationAction, ...]) -> None:
        self._connection.executemany(
            """
            INSERT INTO remediation_actions (
                run_id, action_id, target_asset_id, kind, description, config_path,
                config_format, config_key, previous_value, desired_value, status, verification_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    run_id,
                    action.action_id,
                    action.target_asset_id,
                    action.kind,
                    action.description,
                    action.config_path,
                    action.config_format,
                    action.config_key,
                    action.previous_value,
                    action.desired_value,
                    action.status.value,
                    json.dumps(action.verification_details, sort_keys=True),
                )
                for action in actions
            ],
        )
        self._connection.commit()

    def insert_decision(self, decision: object) -> None:
        from protection_agent.models import DecisionRecord

        if not isinstance(decision, DecisionRecord):
            raise TypeError("decision must be a DecisionRecord")
        self._connection.execute(
            """
            INSERT INTO decision_records (
                run_id, stage, subject, options_considered_json, options_tried_json,
                worked_json, did_not_work_json, decision, rationale, details_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                decision.run_id,
                decision.stage,
                decision.subject,
                json.dumps(decision.options_considered),
                json.dumps(decision.options_tried),
                json.dumps(decision.worked),
                json.dumps(decision.did_not_work),
                decision.decision,
                decision.rationale,
                json.dumps(decision.details, sort_keys=True),
            ),
        )
        self._connection.commit()

    def known_field_fingerprints(self, asset_id: str, collection_name: str) -> dict[str, set[str]]:
        rows = self._connection.execute(
            """
            SELECT field_name, fingerprint
            FROM observations
            WHERE asset_id = ? AND collection_name = ?
            """,
            (asset_id, collection_name),
        ).fetchall()
        known: dict[str, set[str]] = {}
        for row in rows:
            known.setdefault(str(row["field_name"]), set()).add(str(row["fingerprint"]))
        return known

    def action_statuses(self, run_id: str) -> dict[str, ActionStatus]:
        rows = self._connection.execute(
            "SELECT action_id, status FROM remediation_actions WHERE run_id = ?",
            (run_id,),
        ).fetchall()
        return {str(row["action_id"]): ActionStatus(str(row["status"])) for row in rows}

    def latest_findings(self, run_id: str) -> tuple[Finding, ...]:
        rows = self._connection.execute(
            """
            SELECT asset_id, collection_name, field_name, classification, confidence,
                   policy_basis, evidence_json, is_new
            FROM findings
            WHERE run_id = ?
            ORDER BY asset_id, collection_name, field_name
            """,
            (run_id,),
        ).fetchall()
        return tuple(
            Finding(
                asset_id=str(row["asset_id"]),
                collection_name=str(row["collection_name"]),
                field_name=str(row["field_name"]),
                classification=Classification(str(row["classification"])),
                confidence=float(row["confidence"]),
                policy_basis=str(row["policy_basis"]),
                evidence=tuple(json.loads(str(row["evidence_json"]))),
                is_new=bool(row["is_new"]),
            )
            for row in rows
        )

    def latest_observations(self, run_id: str) -> tuple[Observation, ...]:
        rows = self._connection.execute(
            """
            SELECT asset_id, collection_name, field_name, inferred_type, fingerprint,
                   evidence_json, sample_count, source_plugin, metadata_json
            FROM observations
            WHERE run_id = ?
            ORDER BY asset_id, collection_name, field_name
            """,
            (run_id,),
        ).fetchall()
        grouped: dict[tuple[str, str, int, str, str], list[ObservationField]] = {}
        for row in rows:
            key = (
                str(row["asset_id"]),
                str(row["collection_name"]),
                int(row["sample_count"]),
                str(row["source_plugin"]),
                str(row["metadata_json"]),
            )
            grouped.setdefault(key, []).append(
                ObservationField(
                    name=str(row["field_name"]),
                    inferred_type=str(row["inferred_type"]),
                    fingerprint=str(row["fingerprint"]),
                    evidence=tuple(json.loads(str(row["evidence_json"]))),
                )
            )
        observations: list[Observation] = []
        for key, fields in grouped.items():
            asset_id, collection_name, sample_count, source_plugin, metadata_json = key
            observations.append(
                Observation(
                    asset_id=asset_id,
                    collection_name=collection_name,
                    fields=tuple(fields),
                    sample_count=sample_count,
                    source_plugin=source_plugin,
                    metadata=json.loads(metadata_json),
                )
            )
        return tuple(observations)
