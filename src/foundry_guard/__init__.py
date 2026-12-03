"""Defensive examples for keeping credentials out of tool outputs and logs."""

from .adapters import GuardedHTTPClient, guard_tool
from .exchange import (
    ExchangedToken,
    MockSTSExchanger,
    UpstreamTokenExchanger,
)
from .proxy import ZeroTrustProxy
from .redactor import NFKCRedactor, ProtectedOutput
from .vault import EphemeralLease, EphemeralVault

__all__ = [
    "EphemeralLease",
    "EphemeralVault",
    "ExchangedToken",
    "GuardedHTTPClient",
    "MockSTSExchanger",
    "NFKCRedactor",
    "ProtectedOutput",
    "UpstreamTokenExchanger",
    "ZeroTrustProxy",
    "guard_tool",
]
