"""Best-effort output filtering for known protected values."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass

REDACTION_MARKER = "[REDACTED_BY_FOUNDRY_BOUNDARY]"
OUTPUT_LIMIT_MARKER = "[OUTPUT_LIMIT_EXCEEDED]"

# This intentionally covers a small set of common Cyrillic and Greek lookalikes.
# It is not a complete Unicode confusables table or a substitute for isolation.
_COMMON_CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "α": "a",
        "в": "b",
        "с": "c",
        "ϲ": "c",
        "ԁ": "d",
        "е": "e",
        "ε": "e",
        "һ": "h",
        "н": "h",
        "η": "h",
        "і": "i",
        "ι": "i",
        "ј": "j",
        "к": "k",
        "κ": "k",
        "ӏ": "l",
        "м": "m",
        "μ": "m",
        "о": "o",
        "ο": "o",
        "р": "p",
        "ρ": "p",
        "ѕ": "s",
        "т": "t",
        "τ": "t",
        "х": "x",
        "χ": "x",
        "у": "y",
        "υ": "y",
        "з": "z",
        "ζ": "z",
    }
)


@dataclass(frozen=True, slots=True)
class ProtectedOutput:
    """Tool output plus request-local values that must be scrubbed."""

    text: str
    protected_values: tuple[str, ...]


class NFKCRedactor:
    """Redact a whole output if it contains a normalized protected value.

    NFKC normalization, common-lookalike mapping, and whitespace removal catch
    selected variations. This is not a complete Unicode confusables table and
    must not be treated as the security boundary.
    """

    __slots__ = ("_normalized_secrets", "_max_payload_chars")

    def __init__(
        self,
        protected_values: Iterable[str],
        *,
        max_payload_chars: int = 1_000_000,
    ) -> None:
        if max_payload_chars < 1:
            raise ValueError("max_payload_chars must be at least 1")
        normalized = {
            self._normalize(value)
            for value in protected_values
            if isinstance(value, str) and value
        }
        self._normalized_secrets = tuple(sorted(normalized, key=len, reverse=True))
        self._max_payload_chars = max_payload_chars

    @staticmethod
    def _normalize(text: str) -> str:
        normalized = unicodedata.normalize("NFKC", text).casefold()
        normalized = normalized.translate(_COMMON_CONFUSABLES)
        return re.sub(r"\s+", "", normalized)

    def scrub(
        self,
        payload: str,
        additional_protected_values: Iterable[str] = (),
    ) -> tuple[str, bool]:
        if not isinstance(payload, str):
            raise TypeError("payload must be a string")
        if len(payload) > self._max_payload_chars:
            return OUTPUT_LIMIT_MARKER, True

        normalized_payload = self._normalize(payload)
        extra_secrets = (
            self._normalize(value)
            for value in additional_protected_values
            if isinstance(value, str) and value
        )
        if any(
            secret in normalized_payload
            for secret in (*self._normalized_secrets, *extra_secrets)
        ):
            return REDACTION_MARKER, True
        return payload, False
