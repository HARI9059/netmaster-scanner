
"""Unit tests for the controlled TCP port scanner."""

import unittest
from unittest.mock import MagicMock, patch

from master_pentest.core.engine import PentestEngine
from master_pentest.modules.scanning.port_scanner import (
    TCPPortScanner,
    PortScannerError,
    parse_ports,
)


class TestPortParser(unittest.TestCase):

    def test_parse_comma_separated_ports(self):
        self.assertEqual(parse_ports("22,80,443"), [22, 80, 443])

    def test_parse_port_range(self):
        self.assertEqual(parse_ports("80-82"), [80, 81, 82])

    def test_parse_duplicates(self):
        self.assertEqual(parse_ports("80,80,443"), [80, 443])

    def test_reject_invalid_port(self):
        with self.assertRaises(PortScannerError):
            parse_ports("80,70000")

    def test_reject_invalid_range(self):
        with self.assertRaises(PortScannerError):
            parse_ports("100-10")

    def test_reject_too_many_ports(self):
        with self.assertRaises(PortScannerError):
            parse_ports("1-10", max_ports=5)


class TestTCPPortScanner(unittest.TestCase):

    def setUp(self):
        self.engine = PentestEngine()
        self.scanner = TCPPortScanner(
            engine=self.engine,
            timeout=0.5,
            max_concurrency=2,
        )

    def test_requires_authorization_confirmation(self):
        with self.assertRaises(PortScannerError):
            self.scanner.scan(
                "192.0.2.10",
                "80",
            )

    def test_rejects_invalid_target(self):
        with self.assertRaises(PortScannerError):
            self.scanner.scan(
                "not-an-ip",
                "80",
                authorization_confirmed=True,
            )

    def test_rejects_probe_count_over_limit(self):
        scanner = TCPPortScanner(
            engine=self.engine,
            max_probes=2,
        )

        with self.assertRaises(PortScannerError):
            scanner.scan(
                "192.0.2.10",
                "80,443,8080",
                authorization_confirmed=True,
            )

    @patch("master_pentest.modules.scanning.port_scanner.socket.socket")
    def test_returns_open_port(self, mock_socket):
        connection = MagicMock()
        connection.connect_ex.return_value = 0
        mock_socket.return_value.__enter__.return_value = connection

        results = self.scanner.scan(
            "192.0.2.10",
            "80",
            authorization_confirmed=True,
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].address, "192.0.2.10")
        self.assertEqual(results[0].port, 80)
        self.assertEqual(results[0].state, "open")

    @patch("master_pentest.modules.scanning.port_scanner.socket.socket")
    def test_does_not_return_non_open_port(self, mock_socket):
        connection = MagicMock()
        connection.connect_ex.return_value = 111
        mock_socket.return_value.__enter__.return_value = connection

        results = self.scanner.scan(
            "192.0.2.10",
            "80",
            authorization_confirmed=True,
        )

        self.assertEqual(results, [])

    def test_rejects_invalid_concurrency(self):
        with self.assertRaises(ValueError):
            TCPPortScanner(
                engine=self.engine,
                max_concurrency=500,
            )


if __name__ == "__main__":
    unittest.main()
