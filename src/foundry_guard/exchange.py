"""Upstream short-lived token exchange contracts and offline test doubles."""

from __future__ import annotations

import hashlib
import hmac
import math
import time
from dataclasses import dataclass
from typing import Callable, Protocol

MAX_UPSTREAM_TTL_SECONDS = 5.0


class TokenExchangeError(RuntimeError):
    """Raised when a token exchange cannot safely be completed."""


@dataclass(frozen=True, slots=True)
class ExchangedToken:
    value: str
    host: str
    operation: str
    issued_at: float
    expires_at: float


class UpstreamTokenExchanger(Protocol):
    """Exchange a vault credential for a narrowly scoped upstream token."""

    def exchange(
        self,
        master_secret: str,
        *,
        host: str,
        operation: str,
        ttl_seconds: float,
    ) -> ExchangedToken:
        ...


class MockSTSExchanger:
    """Deterministic offline reference implementation; never use as real STS.

    The same master secret and scope produce the same mock value. This makes
    offline tests reproducible but does not provide real token revocation,
    single-use semantics, or a production identity boundary.
    """

    def __init__(self, *, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock

    def exchange(
        self,
        master_secret: str,
        *,
        host: str,
        operation: str,
        ttl_seconds: float = MAX_UPSTREAM_TTL_SECONDS,
    ) -> ExchangedToken:
        if not isinstance(master_secret, str) or not master_secret:
            raise TokenExchangeError("A master secret is required")
        if not host or not operation:
            raise TokenExchangeError("Host and operation scopes are required")
        if (
            not math.isfinite(ttl_seconds)
            or ttl_seconds <= 0
            or ttl_seconds > MAX_UPSTREAM_TTL_SECONDS
        ):
            raise TokenExchangeError("TTL must be greater than zero and at most 5 seconds")

        scope = f"foundry-guard-mock-sts\0{host}\0{operation}".encode("utf-8")
        digest = hmac.new(
            master_secret.encode("utf-8"),
            scope,
            hashlib.sha256,
        ).hexdigest()
        value = f"sts_eph_{digest}"
        if value == master_secret:
            raise TokenExchangeError("The exchanged token must differ from the master secret")

        issued_at = self._clock()
        return ExchangedToken(
            value=value,
            host=host,
            operation=operation,
            issued_at=issued_at,
            expires_at=issued_at + ttl_seconds,
        )
