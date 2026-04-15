from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

TOKEN_PREFIX = "psd"


@dataclass(slots=True, frozen=True)
class VaultEntry:
    field_name: str
    token: str
    raw_value: str


class FieldPseudonymizer:
    def __init__(self, secret_salt: str) -> None:
        self._secret_salt = secret_salt

    def pseudonymize_document(
        self,
        document: Mapping[str, Any],
        fields: Iterable[str],
    ) -> tuple[dict[str, Any], list[VaultEntry]]:
        transformed = dict(document)
        vault_entries: list[VaultEntry] = []
        for field_name in fields:
            raw_value = transformed.get(field_name)
            if not isinstance(raw_value, str):
                continue
            token = self._token_for(field_name, raw_value)
            transformed[field_name] = token
            vault_entries.append(
                VaultEntry(
                    field_name=field_name,
                    token=token,
                    raw_value=raw_value,
                )
            )
        return transformed, vault_entries

    def restore_document(
        self,
        document: Mapping[str, Any],
        fields: Iterable[str],
        resolve_token: Callable[[str], str | None],
    ) -> dict[str, Any]:
        restored = dict(document)
        for field_name in fields:
            token = restored.get(field_name)
            if not isinstance(token, str):
                continue
            if not token.startswith(f"{TOKEN_PREFIX}:"):
                continue
            raw_value = resolve_token(token)
            if raw_value is not None:
                restored[field_name] = raw_value
        return restored

    def anonymize_document(
        self,
        document: Mapping[str, Any],
        fields: Iterable[str],
        *,
        replacement: str = "[ANONYMIZED]",
    ) -> dict[str, Any]:
        anonymized = dict(document)
        for field_name in fields:
            raw_value = anonymized.get(field_name)
            if not isinstance(raw_value, str):
                continue
            anonymized[field_name] = replacement
        return anonymized

    def _token_for(self, field_name: str, raw_value: str) -> str:
        digest_source = f"{field_name}:{raw_value}:{self._secret_salt}".encode()
        digest = hashlib.sha256(digest_source).hexdigest()[:20]
        return f"{TOKEN_PREFIX}:{field_name}:{digest}"
