from __future__ import annotations

import json
import unittest
from pathlib import Path


class SeedDataTest(unittest.TestCase):
    def test_seed_data_contains_expected_pii_fields(self) -> None:
        seed_path = Path("demo/seed/users.json")
        payload = json.loads(seed_path.read_text(encoding="utf-8"))

        self.assertGreaterEqual(len(payload), 2)
        self.assertIn("email", payload[0])
        self.assertIn("full_name", payload[0])
        self.assertIn("phone", payload[0])
        self.assertIn("address", payload[0])


if __name__ == "__main__":
    unittest.main()
