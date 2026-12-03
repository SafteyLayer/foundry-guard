"""In-process, one-use lease handling for trusted tool adapters.

This module is a teaching example, not a hardware-backed secret store or
isolation boundary. Python cannot guarantee that secret bytes are erased.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import time
from dataclasses import dataclass
from threading import RLock
from typing import Callable, TypeVar

T = TypeVar("T")


def fingerprint(value: str) -> str:
    """Return a short, non-reversible identifier for audit correlation."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class EphemeralLease:
    """Opaque, one-use reference; it never contains the underlying credential."""

    lease_id: str
    resource_fingerprint: str
    expires_at: float


@dataclass(frozen=True, slots=True)
class _LeaseState:
    resource_handle: str
    resource_fingerprint: str
    expires_at: float


class EphemeralVault:
    """Keeps credentials inside a trusted process and grants one-use callbacks."""

    def __init__(
        self,
        master_secrets: dict[str, str],
        *,
        max_active_leases: int = 1024,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_active_leases < 1:
            raise ValueError("max_active_leases must be at least 1")
        if not master_secrets:
            raise ValueError("at least one resource credential is required")
        if any(not isinstance(handle, str) or not handle for handle in master_secrets):
            raise ValueError("resource handles must be non-empty strings")
        if any(not isinstance(secret, str) or not secret for secret in master_secrets.values()):
            raise ValueError("credentials must be non-empty strings")

        self._secrets = dict(master_secrets)
        self._leases: dict[str, _LeaseState] = {}
        self._fingerprint_key = secrets.token_bytes(32)
        self._max_active_leases = max_active_leases
        self._clock = clock
        self._lock = RLock()

    def mint_lease(
        self,
        resource_handle: str,
        ttl_seconds: float = 5.0,
    ) -> EphemeralLease:
        """Create an opaque lease for a known resource."""
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a finite positive number")

        with self._lock:
            if resource_handle not in self._secrets:
                raise PermissionError("Unknown resource handle")

            now = self._clock()
            self._leases = {
                lease_id: state
                for lease_id, state in self._leases.items()
                if state.expires_at > now
            }
            if len(self._leases) >= self._max_active_leases:
                raise RuntimeError("Active lease limit reached")

            lease_id = secrets.token_urlsafe(24)
            resource_fp = self.resource_fingerprint(resource_handle)
            expires_at = now + ttl_seconds
            self._leases[lease_id] = _LeaseState(
                resource_handle=resource_handle,
                resource_fingerprint=resource_fp,
                expires_at=expires_at,
            )
            return EphemeralLease(
                lease_id=lease_id,
                resource_fingerprint=resource_fp,
                expires_at=expires_at,
            )

    def resource_fingerprint(self, resource_handle: str) -> str:
        """Return a process-local keyed identifier without exposing the handle."""
        return hmac.new(
            self._fingerprint_key,
            resource_handle.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:16]

    def execute_with_lease(
        self,
        lease: EphemeralLease,
        operation: Callable[[str], T],
    ) -> T:
        """Consume a lease before invoking a trusted adapter with its credential."""
        with self._lock:
            state = self._leases.pop(lease.lease_id, None)
            if state is None:
                raise PermissionError("Lease is invalid or already consumed")
            if (
                state.expires_at <= self._clock()
                or lease.expires_at != state.expires_at
                or lease.resource_fingerprint != state.resource_fingerprint
            ):
                raise PermissionError("Lease is invalid or expired")
            secret = self._secrets[state.resource_handle]

        # The lease is already consumed if the callback fails. The callback must
        # be trusted; this does not isolate credentials from hostile code.
        return operation(secret)

    def close(self) -> None:
        """Drop references to credentials and outstanding leases.

        This is best-effort reference cleanup only; it is not secure memory
        erasure and cannot remove copies held by Python or callback code.
        """
        with self._lock:
            self._leases.clear()
            self._secrets.clear()
