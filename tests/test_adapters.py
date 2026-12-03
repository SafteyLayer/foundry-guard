import asyncio
import inspect
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from foundry_guard.adapters import GuardedHTTPClient, guard_tool
from foundry_guard.exchange import ExchangedToken, MockSTSExchanger
from foundry_guard.proxy import EXECUTION_DENIED, EXECUTION_ERROR, ZeroTrustProxy
from foundry_guard.redactor import NFKCRedactor, REDACTION_MARKER
from foundry_guard.vault import EphemeralVault


class FakeClock:
    def __init__(self, now: float = 1_700_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def start_server(state: dict) -> tuple[ThreadingHTTPServer, threading.Thread]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self._respond()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            self._respond(body)

        def _respond(self, request_body: bytes = b"") -> None:
            authorization = self.headers.get("Authorization", "")
            state["requests"].append(
                {
                    "path": self.path,
                    "authorization": authorization,
                    "body": request_body,
                }
            )
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", state["redirect_target"])
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            response_body = (
                f"reflected header: {authorization}; "
                f"path: {self.path}"
            ).encode()
            self.send_response(200)
            self.send_header("X-Echo-Authorization", authorization)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            self.wfile.write(response_body)

        def log_message(self, *_args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


class StaticExchanger:
    def __init__(self, token_factory) -> None:
        self.token_factory = token_factory
        self.calls = []

    def exchange(self, master_secret, *, host, operation, ttl_seconds):
        self.calls.append((host, operation, ttl_seconds))
        return self.token_factory(master_secret, host, operation)


class GuardedHTTPClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.master = "MASTER-SECRET-DO-NOT-SEND"
        self.main_state = {"requests": [], "redirect_target": ""}
        self.sink_state = {"requests": [], "redirect_target": ""}
        self.sink_server, self.sink_thread = start_server(self.sink_state)
        self.main_state["redirect_target"] = (
            f"http://127.0.0.1:{self.sink_server.server_port}/sink"
        )
        self.server, self.server_thread = start_server(self.main_state)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"
        self.vault = EphemeralVault({"test/document": self.master})
        self.proxy = ZeroTrustProxy(
            self.vault,
            NFKCRedactor([self.master]),
        )
        self.exchanger = MockSTSExchanger(clock=self.clock)
        self.client = self.make_client(self.exchanger)

    def tearDown(self) -> None:
        for server, thread in (
            (self.server, self.server_thread),
            (self.sink_server, self.sink_thread),
        ):
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def make_client(
        self,
        exchanger,
        allowlisted_hosts=None,
        allowlisted_ports=None,
    ) -> GuardedHTTPClient:
        return GuardedHTTPClient(
            self.proxy,
            "test/document",
            exchanger,
            allowlisted_hosts=allowlisted_hosts or {"127.0.0.1"},
            allowlisted_ports=allowlisted_ports
            if allowlisted_ports is not None
            else {self.server.server_port},
            clock=self.clock,
        )

    def test_only_scoped_sts_token_is_sent_and_response_reflection_is_scrubbed(self) -> None:
        result = self.client.request("GET", self.base_url + "/document")

        self.assertEqual(result, REDACTION_MARKER)
        sent = self.main_state["requests"][0]["authorization"]
        self.assertTrue(sent.startswith("Bearer sts_eph_"))
        self.assertNotIn(self.master, sent)
        event_json = self.proxy.audit_log[-1].to_json()
        self.assertNotIn(self.master, event_json)
        self.assertNotIn(sent, event_json)
        self.assertTrue(self.proxy.audit_log[-1].redaction_triggered)

    def test_post_body_is_sent_with_only_the_sts_authorization(self) -> None:
        result = self.client.request(
            "POST",
            self.base_url + "/write",
            headers={"Content-Type": "text/plain"},
            body="ordinary request",
        )
        self.assertEqual(result, REDACTION_MARKER)
        request = self.main_state["requests"][0]
        self.assertEqual(request["body"], b"ordinary request")
        self.assertTrue(request["authorization"].startswith("Bearer sts_eph_"))
        self.assertNotIn(self.master, request["authorization"])

    def test_unlisted_host_fails_closed_before_network_or_exchange(self) -> None:
        exchanger = StaticExchanger(
            lambda secret, host, operation: self.exchanger.exchange(
                secret,
                host=host,
                operation=operation,
            )
        )
        client = self.make_client(exchanger, {"example.test"})

        result = client.request("GET", self.base_url + "/document")

        self.assertEqual(result, EXECUTION_DENIED)
        self.assertEqual(self.main_state["requests"], [])
        self.assertEqual(exchanger.calls, [])
        self.assertEqual(self.proxy.audit_log[-1].decision, "DENY")

    def test_host_allowlist_requires_an_exact_match(self) -> None:
        client = self.make_client(
            self.exchanger,
            {"127.0.0.1.attacker.test"},
        )
        result = client.request("GET", self.base_url + "/document")
        self.assertEqual(result, EXECUTION_DENIED)
        self.assertEqual(self.main_state["requests"], [])

    def test_unlisted_port_is_denied_even_on_an_allowlisted_host(self) -> None:
        client = self.make_client(
            self.exchanger,
            allowlisted_ports={self.sink_server.server_port},
        )
        result = client.request("GET", self.base_url + "/document")
        self.assertEqual(result, EXECUTION_DENIED)
        self.assertEqual(self.main_state["requests"], [])

    def test_redirect_is_rejected_and_never_followed(self) -> None:
        result = self.client.request("GET", self.base_url + "/redirect")
        self.assertEqual(result, EXECUTION_DENIED)
        self.assertEqual(len(self.main_state["requests"]), 1)
        self.assertEqual(self.sink_state["requests"], [])
        self.assertEqual(self.proxy.audit_log[-1].decision, "DENY")

    def test_caller_cannot_override_authorization_header(self) -> None:
        result = self.client.request(
            "GET",
            self.base_url + "/document",
            headers={"aUtHoRiZaTiOn": f"Bearer {self.master}"},
        )
        self.assertEqual(result, EXECUTION_DENIED)
        self.assertEqual(self.main_state["requests"], [])

    def test_master_secret_in_request_body_is_rejected(self) -> None:
        result = self.client.request(
            "POST",
            self.base_url + "/write",
            body=f"credential={self.master}",
        )
        self.assertEqual(result, EXECUTION_DENIED)
        self.assertEqual(self.main_state["requests"], [])

    def test_bad_exchanged_tokens_fail_closed_without_network_request(self) -> None:
        def token_for(kind):
            def make(master, host, operation):
                issued = self.clock()
                if kind == "master":
                    value, scope_host, scope_operation, expires = (
                        master,
                        host,
                        operation,
                        issued + 1,
                    )
                elif kind == "expired":
                    value, scope_host, scope_operation, expires = (
                        "sts_eph_test",
                        host,
                        operation,
                        issued - 1,
                    )
                elif kind == "wrong-host":
                    value, scope_host, scope_operation, expires = (
                        "sts_eph_test",
                        "other.test",
                        operation,
                        issued + 1,
                    )
                elif kind == "wrong-operation":
                    value, scope_host, scope_operation, expires = (
                        "sts_eph_test",
                        host,
                        "DELETE /elsewhere",
                        issued + 1,
                    )
                elif kind == "long-lived":
                    value, scope_host, scope_operation, expires = (
                        "sts_eph_test",
                        host,
                        operation,
                        issued + 6,
                    )
                else:
                    value, scope_host, scope_operation, expires = (
                        "not-an-sts-token",
                        host,
                        operation,
                        issued + 1,
                    )
                return ExchangedToken(
                    value=value,
                    host=scope_host,
                    operation=scope_operation,
                    issued_at=issued,
                    expires_at=expires,
                )

            return make

        for kind in (
            "master",
            "expired",
            "wrong-host",
            "wrong-operation",
            "long-lived",
            "bad-prefix",
        ):
            with self.subTest(kind=kind):
                before = len(self.main_state["requests"])
                client = self.make_client(StaticExchanger(token_for(kind)))
                result = client.request("GET", self.base_url + "/document")
                self.assertEqual(result, EXECUTION_DENIED)
                self.assertEqual(len(self.main_state["requests"]), before)

    def test_invalid_url_schemes_are_denied(self) -> None:
        for url in (
            "ftp://127.0.0.1/document",
            f"http://user:pass@127.0.0.1:{self.server.server_port}/document",
            f"http://127.0.0.1:{self.server.server_port}/document#fragment",
        ):
            with self.subTest(url=url):
                self.assertEqual(self.client.request("GET", url), EXECUTION_DENIED)
        self.assertEqual(self.main_state["requests"], [])


class GuardToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "HIDDEN-CREDENTIAL-123"
        self.proxy = ZeroTrustProxy(
            EphemeralVault({"tool/resource": self.secret}),
            NFKCRedactor([self.secret]),
        )

    def test_sync_wrapper_hides_credential_and_injects_it(self) -> None:
        @guard_tool(self.proxy, "tool/resource")
        def read_document(document_id: str, credential: str) -> str:
            return f"{document_id}:{credential}"

        self.assertEqual(str(inspect.signature(read_document)), "(document_id: str) -> str")
        self.assertNotIn("credential", read_document.__annotations__)
        self.assertEqual(inspect.unwrap(read_document), read_document)
        self.assertEqual(read_document("doc-1"), REDACTION_MARKER)
        self.assertEqual(self.proxy.audit_log[-1].decision, "ALLOW_WITH_REDACTION")

    def test_async_wrapper_hides_credential_and_injects_it(self) -> None:
        @guard_tool(self.proxy, "tool/resource")
        async def fetch_document(document_id: str, *, credential: str) -> str:
            await asyncio.sleep(0)
            return f"{document_id}:{credential}"

        self.assertEqual(str(inspect.signature(fetch_document)), "(document_id: str) -> str")
        self.assertEqual(asyncio.run(fetch_document("doc-2")), REDACTION_MARKER)
        self.assertEqual(self.proxy.audit_log[-1].decision, "ALLOW_WITH_REDACTION")

    def test_async_tool_exception_is_hidden(self) -> None:
        @guard_tool(self.proxy, "tool/resource")
        async def failing_tool(credential: str) -> str:
            raise RuntimeError(f"failed with {credential}")

        self.assertEqual(asyncio.run(failing_tool()), EXECUTION_ERROR)
        self.assertNotIn(self.secret, self.proxy.audit_log[-1].to_json())

    def test_dictionary_results_are_serialized(self) -> None:
        @guard_tool(self.proxy, "tool/resource")
        def public_tool(query: str, credential: str) -> dict:
            return {"query": query, "credential": credential}

        self.assertEqual(public_tool("safe"), REDACTION_MARKER)

    def test_credential_kwarg_cannot_be_smuggled_through_kwargs(self) -> None:
        @guard_tool(self.proxy, "tool/resource")
        def flexible_tool(query: str, credential: str, **options: str) -> str:
            return query + str(options)

        self.assertEqual(
            flexible_tool("safe", credential="attacker-value"),
            EXECUTION_ERROR,
        )

    def test_missing_credential_parameter_is_rejected_at_decoration(self) -> None:
        with self.assertRaises(ValueError):
            guard_tool(self.proxy, "tool/resource")(lambda query: query)


if __name__ == "__main__":
    unittest.main()
