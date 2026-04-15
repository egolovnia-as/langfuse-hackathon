from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from demo_common.runtime_config import ProxyFieldConfigLoader


class ProxyFieldConfigLoaderTest(unittest.TestCase):
    def test_loader_reads_current_file_contents(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "proxy-config.json"
            config_path.write_text(
                json.dumps({"pseudonymized_fields": ["email", "phone"]}),
                encoding="utf-8",
            )
            loader = ProxyFieldConfigLoader(config_path)

            initial = loader.load()

            config_path.write_text(
                json.dumps({"pseudonymized_fields": ["email", "address"]}),
                encoding="utf-8",
            )
            updated = loader.load()

        self.assertEqual(initial.pseudonymized_fields, ("email", "phone"))
        self.assertEqual(updated.pseudonymized_fields, ("email", "address"))


if __name__ == "__main__":
    unittest.main()
