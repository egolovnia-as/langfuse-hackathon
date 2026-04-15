from __future__ import annotations

from importlib.metadata import entry_points
from typing import cast

from protection_agent.config import AppConfig
from protection_agent.plugins.base import (
    AnalyzerPlugin,
    ClassifierPlugin,
    Plugin,
    RemediatorPlugin,
    SourcePlugin,
)
from protection_agent.plugins.builtin import BUILTIN_PLUGINS


class PluginRegistry:
    def __init__(self, config: AppConfig) -> None:
        self._config = config
        self._sources: list[SourcePlugin] = []
        self._analyzers: list[AnalyzerPlugin] = []
        self._classifiers: list[ClassifierPlugin] = []
        self._remediators: list[RemediatorPlugin] = []

    def load(self) -> None:
        for plugin_id in self._config.enabled_builtin_plugins:
            plugin_factory = BUILTIN_PLUGINS[plugin_id]
            self._register(cast(Plugin, plugin_factory()))
        for entry_point in entry_points(group=self._config.plugin_entrypoint_group):
            loaded = entry_point.load()
            plugin = loaded() if callable(loaded) else loaded
            self._register(cast(Plugin, plugin))
        if not self._sources:
            raise RuntimeError("no source plugins loaded")
        if not self._analyzers:
            raise RuntimeError("no analyzer plugins loaded")
        if not self._classifiers:
            raise RuntimeError("no classifier plugins loaded")
        if not self._remediators:
            raise RuntimeError("no remediator plugins loaded")

    @property
    def sources(self) -> tuple[SourcePlugin, ...]:
        return tuple(self._sources)

    @property
    def analyzers(self) -> tuple[AnalyzerPlugin, ...]:
        return tuple(self._analyzers)

    @property
    def classifiers(self) -> tuple[ClassifierPlugin, ...]:
        return tuple(self._classifiers)

    @property
    def remediators(self) -> tuple[RemediatorPlugin, ...]:
        return tuple(self._remediators)

    def _register(self, plugin: Plugin) -> None:
        capability = plugin.metadata.capability
        if capability == "source":
            self._sources.append(cast(SourcePlugin, plugin))
            return
        if capability == "analyzer":
            self._analyzers.append(cast(AnalyzerPlugin, plugin))
            return
        if capability == "classifier":
            self._classifiers.append(cast(ClassifierPlugin, plugin))
            return
        if capability == "remediator":
            self._remediators.append(cast(RemediatorPlugin, plugin))
            return
        raise RuntimeError(f"unsupported plugin capability: {capability}")
