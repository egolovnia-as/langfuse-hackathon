from __future__ import annotations

from protection_agent.audit import DecisionLogger
from protection_agent.config import AppConfig
from protection_agent.llm import OpenAIResponsesDecisionPolicy, apply_policy_upgrades
from protection_agent.models import ActionStatus, Finding, Observation, RunReport, RunStatus
from protection_agent.plugins import PluginRegistry
from protection_agent.state import StateStore
from protection_agent.tracing import trace_span, update_current_span


class Orchestrator:
    def __init__(self, config: AppConfig) -> None:
        self._config = config

    def run_once(self) -> RunReport:
        store = StateStore(self._config.state_path)
        run_id = store.create_run()
        decision_logger = DecisionLogger(store, run_id)
        registry = PluginRegistry(self._config)
        try:
            registry.load()
            decision_logger.log(
                stage="plugins",
                subject="registry",
                options_considered=("builtin-plugins", "entrypoint-plugins"),
                options_tried=("builtin-plugins", "entrypoint-plugins"),
                worked=("builtin-plugins",),
                did_not_work=(),
                decision="load-registered-plugins",
                rationale="The agent requires one source, analyzer, classifier, and remediator capability before a run can proceed.",
                details={
                    "sources": len(registry.sources),
                    "analyzers": len(registry.analyzers),
                    "classifiers": len(registry.classifiers),
                    "remediators": len(registry.remediators),
                },
            )
            with trace_span(
                self._config,
                name="inventory.assets",
                input={"source_count": len(registry.sources)},
            ):
                assets = tuple(
                    asset for plugin in registry.sources for asset in plugin.discover(self._config)
                )
                update_current_span(self._config, output={"asset_count": len(assets)})
            store.insert_assets(run_id, assets)
            decision_logger.log(
                stage="inventory",
                subject="assets",
                options_considered=("configured-assets",),
                options_tried=("configured-assets",),
                worked=("configured-assets",),
                did_not_work=(),
                decision="discover-configured-demo-assets",
                rationale="The vertical slice is driven by environment-defined demo services rather than container introspection.",
                details={"asset_count": len(assets)},
            )

            with trace_span(
                self._config,
                name="analysis.persisted-data",
                input={"analyzer_count": len(registry.analyzers), "asset_count": len(assets)},
            ):
                observations = tuple(
                    observation
                    for plugin in registry.analyzers
                    for observation in plugin.analyze(self._config, assets)
                )
                update_current_span(
                    self._config,
                    output={"observation_count": len(observations)},
                )
            known_fingerprints = {
                (observation.asset_id, observation.collection_name): store.known_field_fingerprints(
                    observation.asset_id,
                    observation.collection_name,
                )
                for observation in observations
            }
            store.insert_observations(run_id, observations)
            decision_logger.log(
                stage="analysis",
                subject="persisted-data",
                options_considered=("api-schema-source", "mongo-sample-source"),
                options_tried=("api-schema-source", "mongo-sample-source"),
                worked=tuple(sorted({observation.source_plugin for observation in observations})),
                did_not_work=(),
                decision="analyze-configured-persisted-surfaces",
                rationale="The agent only inspects persisted schemas and samples supplied by the demo environment.",
                details={"observation_count": len(observations)},
            )

            with trace_span(
                self._config,
                name="classification.findings",
                input={
                    "classifier_count": len(registry.classifiers),
                    "observation_count": len(observations),
                },
            ):
                findings = tuple(
                    finding
                    for plugin in registry.classifiers
                    for finding in plugin.classify(self._config, observations, known_fingerprints)
                )
                findings = self._apply_llm_policy(
                    decision_logger=decision_logger,
                    observations=observations,
                    findings=findings,
                )
                update_current_span(self._config, output={"finding_count": len(findings)})
            store.insert_findings(run_id, findings)
            for finding in findings:
                decision_logger.log(
                    stage="classification",
                    subject=f"{finding.asset_id}:{finding.collection_name}:{finding.field_name}",
                    options_considered=("pii", "non-sensitive"),
                    options_tried=("field-name-rules", "value-pattern-rules"),
                    worked=tuple(
                        item
                        for item in ("field-name-rules", "value-pattern-rules")
                        if item in finding.evidence[-2:]
                    ),
                    did_not_work=(),
                    decision=finding.classification.value,
                    rationale=finding.policy_basis,
                    details={
                        "confidence": finding.confidence,
                        "is_new": finding.is_new,
                        "evidence": list(finding.evidence),
                    },
                )

            with trace_span(
                self._config,
                name="remediation.plan",
                input={
                    "remediator_count": len(registry.remediators),
                    "finding_count": len(findings),
                },
            ):
                actions = tuple(
                    action
                    for plugin in registry.remediators
                    for action in plugin.plan(self._config, assets, findings)
                )
                update_current_span(self._config, output={"action_count": len(actions)})
            decision_logger.log(
                stage="remediation-plan",
                subject="proxy-reroute",
                options_considered=("plan-only", "reroute-through-proxy", "schema-pruning"),
                options_tried=("reroute-through-proxy",),
                worked=("reroute-through-proxy",) if actions else (),
                did_not_work=("reroute-through-proxy",) if not actions else (),
                decision="create-reroute-action" if actions else "no-action-required",
                rationale="The demo slice uses a bounded config rewrite to redirect API persistence through a pseudonymization proxy.",
                details={"action_count": len(actions), "mode": self._config.remediation_mode.value},
            )
            with trace_span(
                self._config,
                name="remediation.apply",
                input={"planned_action_count": len(actions)},
            ):
                applied_actions = actions
                for plugin in registry.remediators:
                    applied_actions = plugin.apply(self._config, applied_actions)
                update_current_span(
                    self._config,
                    output={
                        "applied_action_count": len(applied_actions),
                        "applied": sum(
                            1
                            for action in applied_actions
                            if action.status == ActionStatus.APPLIED
                        ),
                        "failed": sum(
                            1
                            for action in applied_actions
                            if action.status == ActionStatus.FAILED
                        ),
                    },
                )
            store.insert_actions(run_id, applied_actions)
            for action in applied_actions:
                decision_logger.log(
                    stage="remediation-apply",
                    subject=action.action_id,
                    options_considered=("plan-only", "apply-config-update"),
                    options_tried=("apply-config-update",)
                    if self._config.remediation_mode.value == "apply"
                    else (),
                    worked=("apply-config-update",)
                    if action.status == ActionStatus.APPLIED
                    else (),
                    did_not_work=("apply-config-update",)
                    if action.status == ActionStatus.FAILED
                    else (),
                    decision=action.status.value,
                    rationale=action.description,
                    details=action.verification_details,
                )

            store.complete_run(run_id, RunStatus.SUCCEEDED)
            return RunReport(
                run_id=run_id,
                status=RunStatus.SUCCEEDED,
                assets=assets,
                observations=observations,
                findings=findings,
                actions=applied_actions,
                decisions=decision_logger.records,
            )
        except Exception as error:
            decision_logger.log(
                stage="run",
                subject="failure",
                options_considered=("complete-run",),
                options_tried=("complete-run",),
                worked=(),
                did_not_work=("complete-run",),
                decision="failed",
                rationale="The run could not complete successfully.",
                details={"error": f"{type(error).__name__}: {error}"},
            )
            store.complete_run(run_id, RunStatus.FAILED, error=f"{type(error).__name__}: {error}")
            return RunReport(
                run_id=run_id,
                status=RunStatus.FAILED,
                assets=(),
                observations=(),
                findings=(),
                actions=(),
                decisions=decision_logger.records,
                error=f"{type(error).__name__}: {error}",
            )
        finally:
            store.close()

    def _apply_llm_policy(
        self,
        *,
        decision_logger: DecisionLogger,
        observations: tuple[Observation, ...],
        findings: tuple[Finding, ...],
    ) -> tuple[Finding, ...]:
        policy = OpenAIResponsesDecisionPolicy.from_config(self._config)
        if policy is None:
            if self._config.llm_mode == "assist":
                decision_logger.log(
                    stage="classification-assist",
                    subject="llm-policy",
                    options_considered=("deterministic-only", "llm-upgrade-assist"),
                    options_tried=("llm-upgrade-assist",),
                    worked=(),
                    did_not_work=("llm-upgrade-assist",),
                    decision="fallback-deterministic",
                    rationale="LLM assist was requested but the API base URL, key, or model configuration is incomplete.",
                    details={"llm_mode": self._config.llm_mode},
                )
            return findings
        try:
            result = policy.review(observations, findings)
            upgraded_findings = apply_policy_upgrades(findings, result)
            upgraded_count = sum(
                1
                for before, after in zip(findings, upgraded_findings, strict=True)
                if before.classification != after.classification
            )
            decision_logger.log(
                stage="classification-assist",
                subject="llm-policy",
                options_considered=("deterministic-only", "llm-upgrade-assist"),
                options_tried=("llm-upgrade-assist",),
                worked=("llm-upgrade-assist",),
                did_not_work=(),
                decision="apply-llm-upgrades" if upgraded_count else "keep-deterministic-findings",
                rationale="The LLM may only upgrade bounded findings from non-sensitive to pii.",
                details={
                    "llm_mode": self._config.llm_mode,
                    "llm_model": self._config.llm_model or "",
                    "response_id": result.response_id or "",
                    "upgrade_count": upgraded_count,
                },
            )
            return upgraded_findings
        except Exception as error:
            decision_logger.log(
                stage="classification-assist",
                subject="llm-policy",
                options_considered=("deterministic-only", "llm-upgrade-assist"),
                options_tried=("llm-upgrade-assist",),
                worked=(),
                did_not_work=("llm-upgrade-assist",),
                decision="fallback-deterministic",
                rationale="The LLM assist path failed, so the deterministic findings were preserved.",
                details={
                    "llm_mode": self._config.llm_mode,
                    "llm_model": self._config.llm_model or "",
                    "error": f"{type(error).__name__}: {error}",
                },
            )
            return findings
