from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from demo_common.runtime_config import ProxyFieldConfigLoader


class ProxyConfigContractTest(unittest.TestCase):
    def test_loader_supports_structured_operations_payload(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "proxy-config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "operations": {
                            "write_user": {
                                "enabled": True,
                                "target": {
                                    "kind": "mongo",
                                    "database": "demo_users",
                                    "collection": "users",
                                    "vault_collection": "pseudonymization_vault",
                                },
                                "request_transforms": [
                                    {"field": "email", "action": "pseudonymize"},
                                    {"field": "phone", "action": "anonymize"},
                                ],
                                "response_restore_fields": ["email"],
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )

            config = ProxyFieldConfigLoader(config_path).load()

        self.assertEqual(config.pseudonymized_fields, ("email",))
        write_operation = config.operation("write_user")
        self.assertEqual(write_operation.target.collection, "users")
        self.assertEqual(write_operation.request_transforms[1].action, "anonymize")
        self.assertEqual(write_operation.response_restore_fields, ("email",))


if __name__ == "__main__":
    unittest.main()
