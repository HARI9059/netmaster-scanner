
"""Tests for the dynamic authorization engine."""

import unittest

from master_pentest.core.engine import PentestEngine
from master_pentest.core.scope import ScopeError


class TestPentestEngine(unittest.TestCase):

    def setUp(self):
        self.engine = PentestEngine()

    def test_authorize_ipv4(self):
        self.assertTrue(
            self.engine.authorize_target("192.0.2.10")
        )

    def test_authorize_ipv4_subnet(self):
        self.assertTrue(
            self.engine.authorize_target("192.0.2.0/24")
        )

    def test_authorize_ipv6(self):
        self.assertTrue(
            self.engine.authorize_target("2001:db8::10")
        )

    def test_authorize_ipv6_subnet(self):
        self.assertTrue(
            self.engine.authorize_target("2001:db8::/120")
        )

    def test_reject_invalid_target(self):
        with self.assertRaises(ScopeError):
            self.engine.authorize_target("invalid-ip")

    def test_reject_large_subnet(self):
        with self.assertRaises(ScopeError):
            self.engine.authorize_target("10.0.0.0/8")

    def test_reject_empty_targets(self):
        with self.assertRaises(ScopeError):
            self.engine.authorize_targets([])

    def test_validate_multiple_targets(self):
        result = self.engine.authorize_targets([
            "192.0.2.10",
            "2001:db8::10",
        ])

        self.assertEqual(
            result,
            ["192.0.2.10", "2001:db8::10"],
        )

    def test_reject_invalid_target_in_list(self):
        with self.assertRaises(ScopeError):
            self.engine.authorize_targets([
                "192.0.2.10",
                "invalid-ip",
            ])

    def test_custom_address_limit(self):
        engine = PentestEngine(max_subnet_addresses=128)

        with self.assertRaises(ScopeError):
            engine.authorize_target("192.0.2.0/24")

    def test_reject_invalid_limit(self):
        with self.assertRaises(ValueError):
            PentestEngine(max_subnet_addresses=0)


if __name__ == "__main__":
    unittest.main()
