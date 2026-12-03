"""Credential-aware tool and HTTP adapters."""

from __future__ import annotations

import http.client
import inspect
import json
import re
import ssl
import time
from collections.abc import Mapping
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

from .exchange import (
    MAX_UPSTREAM_TTL_SECONDS,
    ExchangedToken,
    UpstreamTokenExchanger,
)
from .proxy import (
    EXECUTION_DENIED,
    ExecutionDenied,
    ZeroTrustProxy,
)
from .redactor import NFKCRedactor, ProtectedOutput


def guard_tool(
    proxy: ZeroTrustProxy,
    resource_handle: str,
    *,
    credential_parameter: str = "credential",
    agent_id: str | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Wrap a sync or async tool and hide its injected credential parameter.

    The original tool must declare a keyword-capable parameter named by
    ``credential_parameter``. The decorated function's public signature omits
    that parameter; the proxy supplies it only inside the trusted callback.
    """

    def decorate(function: Callable[..., Any]) -> Callable[..., Any]:
        original_signature = inspect.signature(function)
        credential = original_signature.parameters.get(credential_parameter)
        if credential is None or credential.kind is inspect.Parameter.POSITIONAL_ONLY:
            raise ValueError(
                f"Tool must declare keyword-capable {credential_parameter!r} parameter"
            )

        public_parameters = [
            parameter
            for parameter in original_signature.parameters.values()
            if parameter.name != credential_parameter
        ]
        public_signature = original_signature.replace(parameters=public_parameters)
        audit_agent = agent_id or function.__qualname__

        def apply_public_metadata(wrapper: Callable[..., Any]) -> Callable[..., Any]:
            wrapper.__name__ = function.__name__
            wrapper.__qualname__ = function.__qualname__
            wrapper.__module__ = function.__module__
            wrapper.__doc__ = function.__doc__
            wrapper.__annotations__ = {
                name: annotation
                for name, annotation in getattr(function, "__annotations__", {}).items()
                if name != credential_parameter
            }
            wrapper.__signature__ = public_signature  # type: ignore[attr-defined]
            return wrapper

        def call_function(secret: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
            bound = public_signature.bind(*args, **kwargs)
            bound.apply_defaults()
            positional: list[Any] = []
            named: dict[str, Any] = {}

            for parameter in public_parameters:
                value = bound.arguments.get(parameter.name)
                if parameter.kind is inspect.Parameter.POSITIONAL_ONLY:
                    positional.append(value)
                elif parameter.kind is inspect.Parameter.VAR_POSITIONAL:
                    positional.extend(value)
                elif parameter.kind is inspect.Parameter.VAR_KEYWORD:
                    if credential_parameter in value:
                        raise TypeError("Credential parameter is reserved")
                    named.update(value)
                else:
                    named[parameter.name] = value

            named[credential_parameter] = secret
            return function(*positional, **named)

        def as_text(value: Any) -> str:
            if isinstance(value, str):
                return value
            return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

        if inspect.iscoroutinefunction(function):
            async def async_wrapper(*args: Any, **kwargs: Any) -> str:
                async def invoke(secret: str) -> str:
                    result = await call_function(secret, args, kwargs)
                    return as_text(result)

                return await proxy.execute_tool_async(
                    audit_agent,
                    resource_handle,
                    invoke,
                )

            return apply_public_metadata(async_wrapper)

        def sync_wrapper(*args: Any, **kwargs: Any) -> str:
            def invoke(secret: str) -> str:
                return as_text(call_function(secret, args, kwargs))

            return proxy.execute_tool(audit_agent, resource_handle, invoke)

        return apply_public_metadata(sync_wrapper)

    return decorate


class GuardedHTTPClient:
    """HTTP client that exchanges a scoped STS token and never follows redirects."""

    def __init__(
        self,
        proxy: ZeroTrustProxy,
        resource_handle: str,
        exchanger: UpstreamTokenExchanger,
        *,
        allowlisted_hosts: set[str] | frozenset[str],
        allowlisted_ports: set[int] | frozenset[int] | None = None,
        agent_id: str = "guarded-http-client",
        timeout_seconds: float = 5.0,
        max_request_bytes: int = 1_000_000,
        max_response_bytes: int = 1_000_000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if exchanger is None:
            raise ValueError("An UpstreamTokenExchanger is required")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if max_request_bytes < 1 or max_response_bytes < 1:
            raise ValueError("HTTP body size limits must be positive")
        if allowlisted_ports is not None and any(
            not isinstance(port, int) or port < 1 or port > 65535
            for port in allowlisted_ports
        ):
            raise ValueError("allowlisted_ports must contain valid TCP ports")
        self._proxy = proxy
        self._resource_handle = resource_handle
        self._exchanger = exchanger
        self._allowlisted_hosts = {
            host.lower().rstrip(".")
            for host in allowlisted_hosts
            if isinstance(host, str) and host and host != "*"
        }
        self._allowlisted_ports = (
            frozenset(allowlisted_ports) if allowlisted_ports is not None else None
        )
        self._agent_id = agent_id
        self._timeout_seconds = timeout_seconds
        self._max_request_bytes = max_request_bytes
        self._max_response_bytes = max_response_bytes
        self._clock = clock

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: str | bytes | None = None,
    ) -> str:
        """Make one HTTP request; redirects and unlisted destinations are denied."""

        def perform(master_secret: str) -> ProtectedOutput:
            scheme, host, port, target = self._parse_destination(method, url)
            outgoing_headers = self._validate_headers(headers or {})
            body_bytes = body.encode("utf-8") if isinstance(body, str) else body
            if body_bytes is not None and not isinstance(body_bytes, bytes):
                raise ExecutionDenied("Unsupported HTTP request body")
            if body_bytes is not None and len(body_bytes) > self._max_request_bytes:
                raise ExecutionDenied("Request body exceeds configured limit")

            outbound_text = "\n".join(
                [url, *(f"{key}: {value}" for key, value in outgoing_headers.items())]
            )
            if body_bytes:
                try:
                    outbound_text += "\n" + body_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    if master_secret.encode("utf-8") in body_bytes:
                        raise ExecutionDenied("Master credential in request body")
            _, master_would_leak = NFKCRedactor([master_secret]).scrub(outbound_text)
            if master_would_leak:
                raise ExecutionDenied("Master credential in outbound request")

            operation = f"{method.upper()} {target}"
            token = self._exchanger.exchange(
                master_secret,
                host=host,
                operation=operation,
                ttl_seconds=MAX_UPSTREAM_TTL_SECONDS,
            )
            self._validate_token(token, master_secret, host, operation)
            outgoing_headers["Authorization"] = f"Bearer {token.value}"

            connection: http.client.HTTPConnection
            if scheme == "https":
                connection = http.client.HTTPSConnection(
                    host,
                    port=port,
                    timeout=self._timeout_seconds,
                    context=ssl.create_default_context(),
                )
            else:
                connection = http.client.HTTPConnection(
                    host,
                    port=port,
                    timeout=self._timeout_seconds,
                )
            try:
                connection.request(
                    method.upper(),
                    target,
                    body=body_bytes,
                    headers=outgoing_headers,
                )
                response = connection.getresponse()
                if 300 <= response.status < 400:
                    # http.client does not follow redirects; reject them explicitly.
                    response.close()
                    raise ExecutionDenied("HTTP redirects are disabled")
                response_body = response.read(self._max_response_bytes + 1)
                if len(response_body) > self._max_response_bytes:
                    raise ExecutionDenied("Response body exceeds configured limit")
                response_text = json.dumps(
                    {
                        "status": response.status,
                        "headers": list(response.getheaders()),
                        "body": response_body.decode("utf-8", errors="replace"),
                    },
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
            finally:
                connection.close()

            return ProtectedOutput(
                text=response_text,
                protected_values=(master_secret, token.value),
            )

        return self._proxy.execute_tool(
            self._agent_id,
            self._resource_handle,
            perform,
        )

    def _parse_destination(
        self,
        method: str,
        url: str,
    ) -> tuple[str, str, int | None, str]:
        if not isinstance(method, str) or not re.fullmatch(r"[A-Za-z]{1,16}", method):
            raise ExecutionDenied("Invalid HTTP method")
        if not isinstance(url, str):
            raise ExecutionDenied("Invalid destination URL")

        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower().rstrip(".")
        try:
            port = parsed.port
        except ValueError as error:
            raise ExecutionDenied("Invalid destination port") from error
        if (
            scheme not in {"http", "https"}
            or not host
            or parsed.username is not None
            or parsed.password is not None
            or host not in self._allowlisted_hosts
            or parsed.fragment
        ):
            raise ExecutionDenied("Destination is not explicitly allowlisted")
        effective_port = port if port is not None else (443 if scheme == "https" else 80)
        if self._allowlisted_ports is None:
            if effective_port != (443 if scheme == "https" else 80):
                raise ExecutionDenied("Non-default destination port is not allowlisted")
        elif effective_port not in self._allowlisted_ports:
            raise ExecutionDenied("Destination port is not explicitly allowlisted")

        target = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        if any(ord(character) < 0x20 for character in target):
            raise ExecutionDenied("Invalid request target")
        return scheme, host, effective_port, target

    @staticmethod
    def _validate_headers(headers: Mapping[str, str]) -> dict[str, str]:
        outgoing: dict[str, str] = {}
        for key, value in headers.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ExecutionDenied("HTTP headers must be strings")
            normalized_key = key.lower()
            if normalized_key == "authorization":
                raise ExecutionDenied("Authorization is managed by the guarded client")
            if normalized_key in {
                "host",
                "content-length",
                "connection",
                "transfer-encoding",
            }:
                raise ExecutionDenied("Caller cannot override a protected HTTP header")
            if not key or any(character in key + value for character in "\r\n"):
                raise ExecutionDenied("Invalid HTTP header")
            outgoing[key] = value
        return outgoing

    def _validate_token(
        self,
        token: ExchangedToken,
        master_secret: str,
        host: str,
        operation: str,
    ) -> None:
        now = self._clock()
        if (
            not isinstance(token, ExchangedToken)
            or not token.value.startswith("sts_eph_")
            or token.value == master_secret
            or token.host != host
            or token.operation != operation
            or token.issued_at > now
            or token.expires_at <= now
            or token.expires_at <= token.issued_at
            or token.expires_at - token.issued_at > MAX_UPSTREAM_TTL_SECONDS
        ):
            raise ExecutionDenied("Exchanged token is invalid, expired, or out of scope")
