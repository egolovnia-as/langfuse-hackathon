from __future__ import annotations

import unittest

from demo_common.pseudonymization import FieldPseudonymizer


class FieldPseudonymizerTest(unittest.TestCase):
    def test_round_trip_restores_original_values(self) -> None:
        pseudonymizer = FieldPseudonymizer(secret_salt="demo-salt")
        document = {
            "id": "usr-1",
            "email": "user@example.com",
            "phone": "+49-30-123",
            "preferences": {"language": "en"},
        }

        transformed, vault_entries = pseudonymizer.pseudonymize_document(
            document=document,
            fields=("email", "phone"),
        )

        lookup = {entry.token: entry.raw_value for entry in vault_entries}
        restored = pseudonymizer.restore_document(
            document=transformed,
            fields=("email", "phone"),
            resolve_token=lookup.get,
        )

        self.assertNotEqual(document["email"], transformed["email"])
        self.assertNotEqual(document["phone"], transformed["phone"])
        self.assertEqual(restored["email"], document["email"])
        self.assertEqual(restored["phone"], document["phone"])
        self.assertEqual(restored["preferences"], document["preferences"])

    def test_anonymize_document_only_touches_selected_string_fields(self) -> None:
        pseudonymizer = FieldPseudonymizer(secret_salt="demo-salt")
        document = {
            "email": "user@example.com",
            "phone": "+49-30-123",
            "preferences": {"language": "en"},
        }

        anonymized = pseudonymizer.anonymize_document(
            document=document,
            fields=("phone", "preferences"),
            replacement="[MASKED]",
        )

        self.assertEqual(anonymized["email"], "user@example.com")
        self.assertEqual(anonymized["phone"], "[MASKED]")
        self.assertEqual(anonymized["preferences"], {"language": "en"})


if __name__ == "__main__":
    unittest.main()
