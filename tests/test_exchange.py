import unittest

from foundry_guard.exchange import (
    MAX_UPSTREAM_TTL_SECONDS,
    MockSTSExchanger,
    TokenExchangeError,
)


class FakeClock:
    def __init__(self, now: float = 1_700_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class MockSTSExchangerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.exchanger = MockSTSExchanger(clock=self.clock)

    def test_mock_token_is_deterministic_and_scoped(self) -> None:
        first = self.exchanger.exchange(
            "master-secret",
            host="api.example.test",
            operation="GET /documents",
        )
        second = self.exchanger.exchange(
            "master-secret",
            host="api.example.test",
            operation="GET /documents",
        )
        other_scope = self.exchanger.exchange(
            "master-secret",
            host="api.example.test",
            operation="POST /documents",
        )

        self.assertEqual(first.value, second.value)
        self.assertNotEqual(first.value, other_scope.value)
        self.assertTrue(first.value.startswith("sts_eph_"))
        self.assertNotEqual(first.value, "master-secret")
        self.assertEqual(first.host, "api.example.test")
        self.assertEqual(first.operation, "GET /documents")

    def test_default_lifetime_is_at_most_five_seconds(self) -> None:
        token = self.exchanger.exchange(
            "master-secret",
            host="api.example.test",
            operation="GET /",
        )
        self.assertGreater(token.expires_at, token.issued_at)
        self.assertLessEqual(
            token.expires_at - token.issued_at,
            MAX_UPSTREAM_TTL_SECONDS,
        )

    def test_custom_shorter_lifetime_is_respected(self) -> None:
        token = self.exchanger.exchange(
            "master-secret",
            host="api.example.test",
            operation="GET /",
            ttl_seconds=1.25,
        )
        self.assertEqual(token.expires_at - token.issued_at, 1.25)

    def test_lifetime_over_five_seconds_is_rejected(self) -> None:
        with self.assertRaises(TokenExchangeError):
            self.exchanger.exchange(
                "master-secret",
                host="api.example.test",
                operation="GET /",
                ttl_seconds=5.01,
            )

    def test_zero_and_negative_lifetimes_are_rejected(self) -> None:
        for ttl in (0, -1):
            with self.subTest(ttl=ttl):
                with self.assertRaises(TokenExchangeError):
                    self.exchanger.exchange(
                        "master-secret",
                        host="api.example.test",
                        operation="GET /",
                        ttl_seconds=ttl,
                    )

    def test_empty_secret_or_scope_is_rejected(self) -> None:
        for secret, host, operation in (
            ("", "api.example.test", "GET /"),
            ("master-secret", "", "GET /"),
            ("master-secret", "api.example.test", ""),
        ):
            with self.subTest(secret=bool(secret), host=host, operation=operation):
                with self.assertRaises(TokenExchangeError):
                    self.exchanger.exchange(
                        secret,
                        host=host,
                        operation=operation,
                    )


if __name__ == "__main__":
    unittest.main()
