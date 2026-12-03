import json
import unittest

from foundry_guard.proxy import (
    EXECUTION_DENIED,
    EXECUTION_ERROR,
    ZeroTrustProxy,
)
from foundry_guard.redactor import (
    NFKCRedactor,
    OUTPUT_LIMIT_MARKER,
    REDACTION_MARKER,
)
from foundry_guard.vault import EphemeralVault


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


class EphemeralVaultTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.secret = "DEMO-SECRET-1234"
        self.vault = EphemeralVault(
            {"demo/resource": self.secret},
            clock=self.clock,
        )

    def test_lease_does_not_contain_the_secret_and_is_one_use(self) -> None:
        lease = self.vault.mint_lease("demo/resource")
        self.assertNotIn(self.secret, repr(lease))
        self.assertEqual(
            self.vault.execute_with_lease(lease, lambda value: value),
            self.secret,
        )
        with self.assertRaises(PermissionError):
            self.vault.execute_with_lease(lease, lambda value: value)

    def test_expired_lease_is_rejected_before_callback(self) -> None:
        lease = self.vault.mint_lease("demo/resource", ttl_seconds=1)
        self.clock.now += 2
        called = False

        def operation(_: str) -> str:
            nonlocal called
            called = True
            return "unexpected"

        with self.assertRaises(PermissionError):
            self.vault.execute_with_lease(lease, operation)
        self.assertFalse(called)

    def test_unknown_resource_is_denied(self) -> None:
        with self.assertRaises(PermissionError):
            self.vault.mint_lease("unknown/resource")


class RedactorTests(unittest.TestCase):
    def test_redacts_case_and_whitespace_variations(self) -> None:
        redactor = NFKCRedactor(["Secret-Value"])
        clean, triggered = redactor.scrub("output: s e c r e t-\n v a l u e")
        self.assertEqual(clean, REDACTION_MARKER)
        self.assertTrue(triggered)

    def test_nfkc_normalizes_compatibility_characters(self) -> None:
        redactor = NFKCRedactor(["office"])
        clean, triggered = redactor.scrub("the oﬃce document")
        self.assertEqual(clean, REDACTION_MARKER)
        self.assertTrue(triggered)

    def test_maps_selected_unicode_lookalikes(self) -> None:
        redactor = NFKCRedactor(["SECRET"])
        clean, triggered = redactor.scrub("ЅΕСRΕΤ")
        self.assertEqual(clean, REDACTION_MARKER)
        self.assertTrue(triggered)

    def test_preserves_safe_text(self) -> None:
        redactor = NFKCRedactor(["known-secret"])
        self.assertEqual(redactor.scrub("ordinary output"), ("ordinary output", False))

    def test_caps_large_payloads_before_normalization(self) -> None:
        redactor = NFKCRedactor([], max_payload_chars=8)
        self.assertEqual(redactor.scrub("x" * 9), (OUTPUT_LIMIT_MARKER, True))


class ProxyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "DEMO-SECRET-1234"
        self.resource = "demo/private-document"
        vault = EphemeralVault({self.resource: self.secret})
        self.proxy = ZeroTrustProxy(vault, NFKCRedactor([self.secret]))

    def test_tool_output_and_audit_do_not_contain_credential(self) -> None:
        result = self.proxy.execute_tool(
            agent_id="test-agent",
            resource_handle=self.resource,
            tool_fn=lambda secret: f"document text\n{secret}",
        )

        self.assertEqual(result, REDACTION_MARKER)
        event = self.proxy.audit_log[-1]
        audit_json = event.to_json()
        self.assertNotIn(self.secret, result + audit_json)
        self.assertNotIn(self.resource, audit_json)
        self.assertNotIn("test-agent", audit_json)
        self.assertNotIn("lease_id", audit_json)
        self.assertEqual(event.decision, "ALLOW_WITH_REDACTION")
        self.assertTrue(event.redaction_triggered)
        self.assertEqual(json.loads(audit_json)["decision"], "ALLOW_WITH_REDACTION")

    def test_tool_exception_message_is_not_returned_or_logged(self) -> None:
        def broken_tool(secret: str) -> str:
            raise RuntimeError(f"adapter failed: {secret}")

        result = self.proxy.execute_tool(
            agent_id="test-agent",
            resource_handle=self.resource,
            tool_fn=broken_tool,
        )

        self.assertEqual(result, EXECUTION_ERROR)
        self.assertNotIn(self.secret, result + self.proxy.audit_log[-1].to_json())
        self.assertEqual(self.proxy.audit_log[-1].decision, "ERROR")

    def test_unknown_resource_is_denied_and_audited_without_raw_values(self) -> None:
        result = self.proxy.execute_tool(
            agent_id="test-agent",
            resource_handle="unknown/resource",
            tool_fn=lambda secret: secret,
        )

        self.assertEqual(result, EXECUTION_DENIED)
        self.assertEqual(self.proxy.audit_log[-1].decision, "DENY")
        self.assertNotIn("unknown/resource", self.proxy.audit_log[-1].to_json())


if __name__ == "__main__":
    unittest.main()
