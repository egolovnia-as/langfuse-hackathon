from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from protection_agent.cli import main
from protection_agent.config import AppConfig
from protection_agent.models import Classification, RemediationMode
from protection_agent.orchestrator import Orchestrator


class PipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tempdir.cleanup)
        self.root = Path(self._tempdir.name)
        self.state_path = self.root / "state.sqlite"
        self.mongo_samples_path = self.root / "mongo_samples.json"
        self.api_schema_path = self.root / "api_schema.json"
        self.demo_config_path = self.root / "demo-config.json"
        self.proxy_config_path = self.root / "proxy-config.json"
        self.demo_config_path.write_text('{"data_access_mode":"direct"}\n', encoding="utf-8")
        self.proxy_config_path.write_text(
            json.dumps({"pseudonymized_fields": []}),
            encoding="utf-8",
        )
        self.mongo_samples_path.write_text(
            json.dumps(
                [
                    {
                        "id": "user-1",
                        "email": "alice@example.com",
                        "full_name": "Alice Example",
                        "phone": "+49123456789",
                        "address": {"line1": "Street 1", "city": "Berlin"},
                        "created_at": "2026-04-15T12:00:00Z",
                        "preferences": {"marketing": False},
                    }
                ]
            ),
            encoding="utf-8",
        )
        self.api_schema_path.write_text(
            json.dumps(
                {
                    "collection_name": "users_api",
                    "sample_count": 1,
                    "fields": [
                        {"name": "id", "type": "string", "examples": ["user-1"]},
                        {"name": "email", "type": "string", "examples": ["alice@example.com"]},
                        {
                            "name": "created_at",
                            "type": "string",
                            "examples": ["2026-04-15T12:00:00Z"],
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        keys = [key for key in os.environ if key.startswith("PROTECTION_AGENT_")]
        for key in keys:
            os.environ.pop(key, None)

    def _set_env(self, *, mode: RemediationMode) -> None:
        os.environ["PROTECTION_AGENT_STATE_PATH"] = str(self.state_path)
        os.environ["PROTECTION_AGENT_REMEDIATION_MODE"] = mode.value
        os.environ["PROTECTION_AGENT_MONGO_SAMPLE_SOURCE"] = str(self.mongo_samples_path)
        os.environ["PROTECTION_AGENT_API_SCHEMA_SOURCE"] = str(self.api_schema_path)
        os.environ["PROTECTION_AGENT_DEMO_CONFIG_PATH"] = str(self.demo_config_path)
        os.environ["PROTECTION_AGENT_DEMO_CONFIG_FORMAT"] = "json"
        os.environ["PROTECTION_AGENT_DEMO_CONFIG_KEY"] = "data_access_mode"
        os.environ["PROTECTION_AGENT_DEMO_DIRECT_VALUE"] = "direct"
        os.environ["PROTECTION_AGENT_DEMO_PROXY_VALUE"] = "proxy"
        os.environ["PROTECTION_AGENT_PROXY_CONFIG_PATH"] = str(self.proxy_config_path)

    def test_cli_run_applies_proxy_reroute_and_persists_audit(self) -> None:
        self._set_env(mode=RemediationMode.APPLY)
        stdout = StringIO()
        stderr = StringIO()

        exit_code = main(["run", "--json"], stdout=stdout, stderr=stderr)

        self.assertEqual(exit_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["status"], "succeeded")
        findings = {item["field_name"]: item["classification"] for item in payload["findings"]}
        self.assertEqual(findings["email"], Classification.PII.value)
        self.assertEqual(findings["full_name"], Classification.PII.value)
        self.assertEqual(findings["preferences"], Classification.NON_SENSITIVE.value)
        self.assertEqual(payload["actions"][0]["status"], "applied")
        demo_config = json.loads(self.demo_config_path.read_text(encoding="utf-8"))
        proxy_config = json.loads(self.proxy_config_path.read_text(encoding="utf-8"))
        self.assertEqual(demo_config["data_access_mode"], "proxy")
        write_transforms = proxy_config["operations"]["write_user"]["request_transforms"]
        transformed_fields = {item["field"] for item in write_transforms}
        self.assertEqual(transformed_fields, {"email", "full_name", "phone", "address"})
        self.assertNotIn("preferences", transformed_fields)
        connection = sqlite3.connect(self.state_path)
        try:
            decision_count = connection.execute("SELECT COUNT(*) FROM decision_records").fetchone()[
                0
            ]
            finding_count = connection.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        finally:
            connection.close()
        self.assertGreaterEqual(decision_count, 5)
        self.assertGreaterEqual(finding_count, 5)
        self.assertEqual(stderr.getvalue(), "")

    def test_second_run_marks_existing_fingerprints_as_not_new(self) -> None:
        self._set_env(mode=RemediationMode.PLAN_ONLY)
        config = AppConfig.from_env()

        first_report = Orchestrator(config).run_once()
        second_report = Orchestrator(config).run_once()

        self.assertEqual(first_report.status.value, "succeeded")
        self.assertEqual(second_report.status.value, "succeeded")
        email_finding = next(
            finding for finding in second_report.findings if finding.field_name == "email"
        )
        self.assertFalse(email_finding.is_new)
        self.assertTrue(any(finding.is_new for finding in first_report.findings))

    def test_plan_only_keeps_demo_config_direct(self) -> None:
        self._set_env(mode=RemediationMode.PLAN_ONLY)

        report = Orchestrator(AppConfig.from_env()).run_once()

        self.assertEqual(report.status.value, "succeeded")
        self.assertEqual(report.actions[0].status.value, "planned")
        demo_config = json.loads(self.demo_config_path.read_text(encoding="utf-8"))
        self.assertEqual(demo_config["data_access_mode"], "direct")

    def test_plan_only_skips_action_when_proxy_policy_and_route_are_current(self) -> None:
        self._set_env(mode=RemediationMode.PLAN_ONLY)
        self.demo_config_path.write_text('{"data_access_mode":"proxy"}\n', encoding="utf-8")
        self.proxy_config_path.write_text(
            json.dumps(
                {
                    "operations": {
                        "write_user": {
                            "request_transforms": [
                                {"field": "address", "action": "pseudonymize"},
                                {"field": "email", "action": "pseudonymize"},
                                {"field": "full_name", "action": "pseudonymize"},
                                {"field": "phone", "action": "pseudonymize"},
                            ]
                        }
                    }
                }
            ),
            encoding="utf-8",
        )

        report = Orchestrator(AppConfig.from_env()).run_once()

        self.assertEqual(report.status.value, "succeeded")
        self.assertEqual(report.actions, ())

    def test_apply_mode_updates_env_config_file_for_demo_reroute(self) -> None:
        env_config_path = self.root / "demo-api.env"
        env_config_path.write_text(
            "DEMO_DATA_MODE=direct\nDEMO_MONGO_DB=demo_users\n", encoding="utf-8"
        )
        self._set_env(mode=RemediationMode.APPLY)
        os.environ["PROTECTION_AGENT_DEMO_CONFIG_PATH"] = str(env_config_path)
        os.environ["PROTECTION_AGENT_DEMO_CONFIG_FORMAT"] = "env"
        os.environ["PROTECTION_AGENT_DEMO_CONFIG_KEY"] = "DEMO_DATA_MODE"

        report = Orchestrator(AppConfig.from_env()).run_once()

        self.assertEqual(report.status.value, "succeeded")
        config_lines = env_config_path.read_text(encoding="utf-8").splitlines()
        proxy_config = json.loads(self.proxy_config_path.read_text(encoding="utf-8"))
        self.assertIn("DEMO_DATA_MODE=proxy", config_lines)
        self.assertIn("DEMO_MONGO_DB=demo_users", config_lines)
        self.assertTrue(proxy_config["operations"]["write_user"]["request_transforms"])

    @patch("protection_agent.plugins.builtin._read_mongo_documents")
    def test_live_mongo_sampling_is_used_when_sample_source_is_unset(
        self, read_mongo_documents: MagicMock
    ) -> None:
        os.environ["PROTECTION_AGENT_STATE_PATH"] = str(self.state_path)
        os.environ["PROTECTION_AGENT_REMEDIATION_MODE"] = RemediationMode.PLAN_ONLY.value
        os.environ["PROTECTION_AGENT_MONGO_URI"] = "mongodb://127.0.0.1:27017"
        os.environ["PROTECTION_AGENT_MONGO_DATABASE"] = "demo_users"
        os.environ["PROTECTION_AGENT_MONGO_COLLECTION"] = "users"
        os.environ["PROTECTION_AGENT_API_SCHEMA_SOURCE"] = str(self.api_schema_path)
        os.environ["PROTECTION_AGENT_DEMO_CONFIG_PATH"] = str(self.demo_config_path)
        os.environ["PROTECTION_AGENT_DEMO_CONFIG_FORMAT"] = "json"
        os.environ["PROTECTION_AGENT_DEMO_CONFIG_KEY"] = "data_access_mode"
        read_mongo_documents.return_value = [
            {
                "id": "user-1",
                "email": "alice@example.com",
                "preferences": {"marketing": False},
            }
        ]

        report = Orchestrator(AppConfig.from_env()).run_once()

        self.assertEqual(report.status.value, "succeeded")
        self.assertTrue(any(finding.field_name == "email" for finding in report.findings))
        read_mongo_documents.assert_called_once()

    @patch("protection_agent.llm.OpenAIResponsesDecisionPolicy.review")
    def test_llm_assist_falls_back_to_deterministic_findings_on_error(
        self, review_policy: MagicMock
    ) -> None:
        self._set_env(mode=RemediationMode.PLAN_ONLY)
        os.environ["PROTECTION_AGENT_LLM_MODE"] = "assist"
        os.environ["PROTECTION_AGENT_LLM_API_KEY"] = "test-key"
        os.environ["PROTECTION_AGENT_LLM_MODEL"] = "chatgpt-4o-latest"
        review_policy.side_effect = RuntimeError("boom")

        report = Orchestrator(AppConfig.from_env()).run_once()

        self.assertEqual(report.status.value, "succeeded")
        findings = {item.field_name: item.classification.value for item in report.findings}
        self.assertEqual(findings["preferences"], Classification.NON_SENSITIVE.value)
        self.assertTrue(
            any(
                decision.stage == "classification-assist"
                and decision.decision == "fallback-deterministic"
                for decision in report.decisions
            )
        )


if __name__ == "__main__":
    unittest.main()
