"""A small execution wrapper that filters outputs and records safe metadata."""

from __future__ import annotations

import inspect
from datetime import datetime, timezone
from typing import Awaitable, Callable

from .redactor import NFKCRedactor, ProtectedOutput
from .telemetry import AuditEvent, AuditTrail, Decision
from .vault import EphemeralLease, EphemeralVault

EXECUTION_DENIED = "[EXECUTION_DENIED]"
EXECUTION_ERROR = "[EXECUTION_ERROR_REDACTED]"


class ExecutionDenied(Exception):
    """Raised by a trusted adapter when a request must fail closed."""


class ZeroTrustProxy:
    """Run trusted tool adapters and return only redacted text to the caller."""

    def __init__(
        self,
        vault: EphemeralVault,
        redactor: NFKCRedactor,
        *,
        max_audit_events: int = 1000,
    ) -> None:
        self._vault = vault
        self._redactor = redactor
        self._audit = AuditTrail(max_events=max_audit_events)

    @property
    def audit_log(self) -> tuple[AuditEvent, ...]:
        return self._audit.events

    def execute_tool(
        self,
        agent_id: str,
        resource_handle: str,
        tool_fn: Callable[[str], str | ProtectedOutput],
        *,
        ttl_seconds: float = 5.0,
    ) -> str:
        lease: EphemeralLease | None = None
        try:
            lease = self._vault.mint_lease(resource_handle, ttl_seconds)
        except PermissionError:
            self._record(agent_id, resource_handle, None, "DENY", False)
            return EXECUTION_DENIED
        except Exception:
            self._record(agent_id, resource_handle, None, "ERROR", True)
            return EXECUTION_ERROR

        try:
            raw_output = self._vault.execute_with_lease(lease, tool_fn)
            safe_output, redacted = self._scrub(raw_output)
            decision: Decision = "ALLOW_WITH_REDACTION" if redacted else "ALLOW"
            self._record(agent_id, resource_handle, lease, decision, redacted)
            return safe_output
        except ExecutionDenied:
            self._record(agent_id, resource_handle, lease, "DENY", False)
            return EXECUTION_DENIED
        except Exception:
            # Never place exception messages or tracebacks in responses or logs:
            # tool exceptions may contain credentials or attacker-controlled text.
            self._record(agent_id, resource_handle, lease, "ERROR", True)
            return EXECUTION_ERROR

    async def execute_tool_async(
        self,
        agent_id: str,
        resource_handle: str,
        tool_fn: Callable[
            [str],
            Awaitable[str | ProtectedOutput] | str | ProtectedOutput,
        ],
        *,
        ttl_seconds: float = 5.0,
    ) -> str:
        """Async counterpart to ``execute_tool`` with the same fail-closed policy."""
        lease: EphemeralLease | None = None
        try:
            lease = self._vault.mint_lease(resource_handle, ttl_seconds)
        except PermissionError:
            self._record(agent_id, resource_handle, None, "DENY", False)
            return EXECUTION_DENIED
        except Exception:
            self._record(agent_id, resource_handle, None, "ERROR", True)
            return EXECUTION_ERROR

        try:
            raw_output = self._vault.execute_with_lease(lease, tool_fn)
            if inspect.isawaitable(raw_output):
                raw_output = await raw_output
            safe_output, redacted = self._scrub(raw_output)
            decision: Decision = "ALLOW_WITH_REDACTION" if redacted else "ALLOW"
            self._record(agent_id, resource_handle, lease, decision, redacted)
            return safe_output
        except ExecutionDenied:
            self._record(agent_id, resource_handle, lease, "DENY", False)
            return EXECUTION_DENIED
        except Exception:
            self._record(agent_id, resource_handle, lease, "ERROR", True)
            return EXECUTION_ERROR

    def _scrub(self, raw_output: object) -> tuple[str, bool]:
        if isinstance(raw_output, ProtectedOutput):
            return self._redactor.scrub(
                raw_output.text,
                raw_output.protected_values,
            )
        if not isinstance(raw_output, str):
            raise TypeError("tool output must be a string or ProtectedOutput")
        return self._redactor.scrub(raw_output)

    def _record(
        self,
        agent_id: str,
        resource_handle: str,
        lease: EphemeralLease | None,
        decision: Decision,
        redaction_triggered: bool,
    ) -> None:
        event = AuditEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            agent_fingerprint=self._audit.fingerprint(agent_id),
            resource_fingerprint=self._vault.resource_fingerprint(resource_handle),
            lease_fingerprint=self._audit.fingerprint(lease.lease_id) if lease else None,
            decision=decision,
            redaction_triggered=redaction_triggered,
        )
        self._audit.append(event)
