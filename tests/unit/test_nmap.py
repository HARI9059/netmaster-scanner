
"""Tests for controlled Nmap discovery."""

import subprocess
import unittest
from unittest.mock import patch, Mock

from master_pentest.core.engine import PentestEngine
from master_pentest.integrations.network.nmap import (
    NmapDiscovery,
    NmapError,
)


SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.0.2.10" addrtype="ipv4"/>
    <hostnames>
      <hostname name="lab-host" type="PTR"/>
    </hostnames>
  </host>
  <host>
    <status state="down"/>
    <address addr="192.0.2.11" addrtype="ipv4"/>
  </host>
</nmaprun>
"""


class TestNmapDiscovery(unittest.TestCase):

    def setUp(self):
        self.engine = PentestEngine()

        with patch(
            "master_pentest.integrations.network.nmap.shutil.which",
            return_value="/usr/bin/nmap",
        ):
            self.discovery = NmapDiscovery(
                self.engine,
                timeout=10,
                max_addresses=4096,
            )

    def test_parse_xml(self):
        hosts = self.discovery._parse_xml(SAMPLE_XML)

        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0].address, "192.0.2.10")
        self.assertEqual(hosts[0].hostname, "lab-host")

    def test_invalid_xml(self):
        with self.assertRaises(NmapError):
            self.discovery._parse_xml("<invalid")

    def test_reject_missing_authorization(self):
        with patch(
            "master_pentest.integrations.network.nmap.subprocess.run"
        ) as mock_run:
            with self.assertRaises(NmapError):
                self.discovery.discover("192.0.2.10")

            mock_run.assert_not_called()

    def test_reject_invalid_target(self):
        with self.assertRaises(NmapError):
            self.discovery.discover(
                "invalid-target",
                authorization_confirmed=True,
            )

    def test_reject_large_subnet(self):
        with patch(
            "master_pentest.integrations.network.nmap.shutil.which",
            return_value="/usr/bin/nmap",
        ):
            limited = NmapDiscovery(
                self.engine,
                timeout=10,
                max_addresses=128,
            )

        with self.assertRaises(NmapError):
            limited.discover(
                "192.0.2.0/24",
                authorization_confirmed=True,
            )

    @patch("master_pentest.integrations.network.nmap.subprocess.run")
    def test_discovery_uses_mocked_nmap(self, mock_run):
        mock_run.return_value = Mock(
            returncode=0,
            stdout=SAMPLE_XML,
            stderr="",
        )

        hosts = self.discovery.discover(
            "192.0.2.0/24",
            authorization_confirmed=True,
        )

        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0].address, "192.0.2.10")
        mock_run.assert_called_once()

        command = mock_run.call_args.args[0]

        self.assertIn("-sn", command)
        self.assertIn("-oX", command)
        self.assertIn("192.0.2.0/24", command)
        self.assertFalse(mock_run.call_args.kwargs["shell"])

    @patch("master_pentest.integrations.network.nmap.subprocess.run")
    def test_discovery_accepts_single_ip(self, mock_run):
        mock_run.return_value = Mock(
            returncode=0,
            stdout=SAMPLE_XML,
            stderr="",
        )

        self.discovery.discover(
            "192.0.2.10",
            authorization_confirmed=True,
        )

        command = mock_run.call_args.args[0]
        self.assertIn("192.0.2.10", command)

    @patch("master_pentest.integrations.network.nmap.subprocess.run")
    def test_ipv6_uses_ipv6_flag(self, mock_run):
        mock_run.return_value = Mock(
            returncode=0,
            stdout="<nmaprun></nmaprun>",
            stderr="",
        )

        self.discovery.discover(
            "2001:db8::10",
            authorization_confirmed=True,
        )

        command = mock_run.call_args.args[0]
        self.assertIn("-6", command)

    @patch("master_pentest.integrations.network.nmap.subprocess.run")
    def test_timeout_is_reported(self, mock_run):
        mock_run.side_effect = subprocess.TimeoutExpired(
            cmd="nmap",
            timeout=10,
        )

        with self.assertRaises(NmapError):
            self.discovery.discover(
                "192.0.2.10",
                authorization_confirmed=True,
            )


if __name__ == "__main__":
    unittest.main()
