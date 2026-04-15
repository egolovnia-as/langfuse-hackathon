from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from protection_agent.config import AppConfig
from protection_agent.models import Asset, Finding, Observation, RemediationAction


@dataclass(frozen=True, slots=True)
class PluginMetadata:
    plugin_id: str
    capability: str
    version: str


class Plugin(Protocol):
    metadata: PluginMetadata


class SourcePlugin(Plugin, Protocol):
    def discover(self, config: AppConfig) -> tuple[Asset, ...]: ...


class AnalyzerPlugin(Plugin, Protocol):
    def analyze(self, config: AppConfig, assets: tuple[Asset, ...]) -> tuple[Observation, ...]: ...


class ClassifierPlugin(Plugin, Protocol):
    def classify(
        self,
        config: AppConfig,
        observations: tuple[Observation, ...],
        known_fingerprints: dict[tuple[str, str], dict[str, set[str]]],
    ) -> tuple[Finding, ...]: ...


class RemediatorPlugin(Plugin, Protocol):
    def plan(
        self, config: AppConfig, assets: tuple[Asset, ...], findings: tuple[Finding, ...]
    ) -> tuple[RemediationAction, ...]: ...

    def apply(
        self, config: AppConfig, actions: tuple[RemediationAction, ...]
    ) -> tuple[RemediationAction, ...]: ...
