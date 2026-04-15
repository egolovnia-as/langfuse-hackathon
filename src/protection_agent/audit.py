from __future__ import annotations

from typing import Any

from protection_agent.models import DecisionRecord
from protection_agent.state import StateStore


class DecisionLogger:
    def __init__(self, store: StateStore, run_id: str) -> None:
        self._store = store
        self._run_id = run_id
        self._records: list[DecisionRecord] = []

    def log(
        self,
        *,
        stage: str,
        subject: str,
        options_considered: tuple[str, ...],
        options_tried: tuple[str, ...],
        worked: tuple[str, ...],
        did_not_work: tuple[str, ...],
        decision: str,
        rationale: str,
        details: dict[str, Any] | None = None,
    ) -> DecisionRecord:
        record = DecisionRecord(
            run_id=self._run_id,
            stage=stage,
            subject=subject,
            options_considered=options_considered,
            options_tried=options_tried,
            worked=worked,
            did_not_work=did_not_work,
            decision=decision,
            rationale=rationale,
            details=details or {},
        )
        self._store.insert_decision(record)
        self._records.append(record)
        return record

    @property
    def records(self) -> tuple[DecisionRecord, ...]:
        return tuple(self._records)
