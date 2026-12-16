
"""Tests for dynamic target validation."""

import unittest

from master_pentest.core.scope import ScopeValidator, ScopeError


class TestScopeValidator(unittest.TestCase):

    def setUp(self):
        self.validator = ScopeValidator()

    def test_ipv4_address(self):
        result = self.validator.validate("192.0.2.10")
        self.assertEqual(str(result), "192.0.2.10")

    def test_ipv4_network(self):
        result = self.validator.validate("192.0.2.0/24")
        self.assertEqual(str(result), "192.0.2.0/24")

    def test_ipv6_address(self):
        result = self.validator.validate("2001:db8::10")
        self.assertEqual(str(result), "2001:db8::10")

    def test_ipv6_network(self):
        result = self.validator.validate("2001:db8::/64")
        self.assertEqual(str(result), "2001:db8::/64")

    def test_invalid_target(self):
        with self.assertRaises(ScopeError):
            self.validator.validate("not-an-ip")

    def test_empty_target(self):
        with self.assertRaises(ScopeError):
            self.validator.validate("")

    def test_whitespace_target(self):
        with self.assertRaises(ScopeError):
            self.validator.validate("   ")

    def test_normalizes_network(self):
        result = self.validator.validate("192.0.2.10/24")
        self.assertEqual(str(result), "192.0.2.0/24")


if __name__ == "__main__":
    unittest.main()
