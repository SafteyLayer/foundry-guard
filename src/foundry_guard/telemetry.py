"""Structured audit events that exclude raw credentials and resource names."""

from __future__ import annotations

import json
import hashlib
import hmac
import secrets
from collections import deque
from dataclasses import asdict, dataclass
from threading import RLock
from typing import Literal

Decision = Literal["ALLOW", "ALLOW_WITH_REDACTION", "DENY", "ERROR"]


@dataclass(frozen=True, slots=True)
class AuditEvent:
    timestamp: str
    agent_fingerprint: str
    resource_fingerprint: str
    lease_fingerprint: str | None
    decision: Decision
    redaction_triggered: bool

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))


class AuditTrail:
    """Thread-safe, bounded in-memory audit event collection."""

    def __init__(self, max_events: int = 1000) -> None:
        if max_events < 1:
            raise ValueError("max_events must be at least 1")
        self._events: deque[AuditEvent] = deque(maxlen=max_events)
        self._fingerprint_key = secrets.token_bytes(32)
        self._lock = RLock()

    def append(self, event: AuditEvent) -> None:
        with self._lock:
            self._events.append(event)

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        with self._lock:
            return tuple(self._events)

    def fingerprint(self, value: str) -> str:
        """Return an unguessable, process-local identifier for audit metadata."""
        return hmac.new(
            self._fingerprint_key,
            value.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:16]
