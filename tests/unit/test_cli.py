
"""Unit tests for the dynamic command-line interface."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from master_pentest.cli import app


class TestMasterPentestCLI(unittest.TestCase):

    def setUp(self):
        self.runner = CliRunner()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.temp_path = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_help_command(self):
        result = self.runner.invoke(app, ["--help"])

        self.assertEqual(result.exit_code, 0)
        self.assertIn("subnet", result.output)
        self.assertIn("scope-check", result.output)
        self.assertIn("discover", result.output)
        self.assertIn("scan", result.output)
        self.assertIn("report", result.output)

    def test_subnet_ipv4(self):
        result = self.runner.invoke(
            app,
            ["subnet", "192.168.1.0/24"],
        )

        self.assertEqual(result.exit_code, 0)
        self.assertIn("192.168.1.0", result.output)
        self.assertIn("254", result.output)

    def test_subnet_ipv6(self):
        result = self.runner.invoke(
            app,
            ["subnet", "2001:db8::/64"],
        )

        self.assertEqual(result.exit_code, 0)
        self.assertIn("2001:db8::", result.output)
        self.assertIn("IP Version", result.output)
        self.assertIn("6", result.output)

    def test_invalid_subnet(self):
        result = self.runner.invoke(
            app,
            ["subnet", "invalid-network"],
        )

        self.assertEqual(result.exit_code, 1)
        self.assertIn("ERROR", result.output)

    def test_valid_dynamic_scope_check(self):
        result = self.runner.invoke(
            app,
            ["scope-check", "192.0.2.10"],
        )

        self.assertEqual(result.exit_code, 0)
        self.assertIn("VALID TARGET", result.output)

    def test_invalid_dynamic_scope_check(self):
        result = self.runner.invoke(
            app,
            ["scope-check", "invalid-ip"],
        )

        self.assertEqual(result.exit_code, 1)
        self.assertIn("ERROR", result.output)

    def test_discovery_disabled_by_configuration(self):
        config_file = self.temp_path / "settings.yaml"

        config_file.write_text(
            """
nmap:
  discovery_enabled: false
""",
            encoding="utf-8",
        )

        result = self.runner.invoke(
            app,
            [
                "discover",
                "192.0.2.10",
                "--config",
                str(config_file),
            ],
        )

        self.assertEqual(result.exit_code, 1)
        self.assertIn("disabled", result.output.lower())

    @patch("master_pentest.cli.NmapDiscovery")
    def test_discovery_requires_confirmation(self, mock_discovery):
        result = self.runner.invoke(
            app,
            ["discover", "192.0.2.10"],
            input="n\n",
        )

        self.assertEqual(result.exit_code, 1)
        self.assertIn("No scan was performed", result.output)
        mock_discovery.assert_not_called()

    @patch("master_pentest.cli.NmapDiscovery")
    def test_discovery_after_confirmation(self, mock_discovery):
        mock_instance = mock_discovery.return_value
        mock_instance.discover.return_value = []

        result = self.runner.invoke(
            app,
            ["discover", "192.0.2.10"],
            input="y\n",
        )

        self.assertEqual(result.exit_code, 0)

        mock_instance.discover.assert_called_once_with(
            "192.0.2.10",
            authorization_confirmed=True,
        )

    def test_large_subnet_rejected_before_confirmation(self):
        result = self.runner.invoke(
            app,
            ["discover", "10.0.0.0/8"],
        )

        self.assertEqual(result.exit_code, 1)
        self.assertIn("addresses", result.output.lower())

    def create_report_input(self):
        input_file = self.temp_path / "assessment.json"

        data = {
            "metadata": {
                "target": "192.0.2.10"
            },
            "summary": {},
            "hosts": [
                {
                    "address": "192.0.2.10",
                    "state": "up",
                    "hostname": "test-host"
                }
            ],
            "open_ports": [
                {
                    "address": "192.0.2.10",
                    "port": 443,
                    "state": "open"
                }
            ],
            "errors": []
        }

        input_file.write_text(
            json.dumps(data),
            encoding="utf-8",
        )

        return input_file

    def test_report_html_generation(self):
        input_file = self.create_report_input()
        output_dir = self.temp_path / "reports"

        result = self.runner.invoke(
            app,
            [
                "report",
                str(input_file),
                "--format",
                "html",
                "--output-dir",
                str(output_dir),
                "--filename",
                "cli-test",
            ],
        )

        self.assertEqual(result.exit_code, 0)
        self.assertIn("REPORT GENERATED SUCCESSFULLY", result.output)

        report_file = output_dir / "cli-test.html"

        self.assertTrue(report_file.exists())
        self.assertIn(
            "192.0.2.10",
            report_file.read_text(encoding="utf-8"),
        )

    def test_report_json_generation(self):
        input_file = self.create_report_input()
        output_dir = self.temp_path / "json-reports"

        result = self.runner.invoke(
            app,
            [
                "report",
                str(input_file),
                "--format",
                "json",
                "--output-dir",
                str(output_dir),
                "--filename",
                "assessment",
            ],
        )

        self.assertEqual(result.exit_code, 0)

        report_file = output_dir / "assessment.json"
        self.assertTrue(report_file.exists())

        generated_data = json.loads(
            report_file.read_text(encoding="utf-8")
        )

        self.assertIn("metadata", generated_data)
        self.assertIn("summary", generated_data)
        self.assertEqual(len(generated_data["hosts"]), 1)

    def test_report_csv_generation(self):
        input_file = self.create_report_input()
        output_dir = self.temp_path / "csv-reports"

        result = self.runner.invoke(
            app,
            [
                "report",
                str(input_file),
                "--format",
                "csv",
                "--output-dir",
                str(output_dir),
                "--filename",
                "assessment",
            ],
        )

        self.assertEqual(result.exit_code, 0)
        self.assertIn("REPORT GENERATED SUCCESSFULLY", result.output)

        report_file = output_dir / "assessment.csv"

        self.assertTrue(report_file.exists())

        csv_content = report_file.read_text(encoding="utf-8")
        self.assertIn("192.0.2.10", csv_content)
        self.assertIn("443", csv_content)

    def test_report_invalid_json(self):
        input_file = self.temp_path / "invalid.json"

        input_file.write_text(
            "{invalid json",
            encoding="utf-8",
        )

        result = self.runner.invoke(
            app,
            ["report", str(input_file)],
        )

        self.assertEqual(result.exit_code, 1)
        self.assertIn("invalid JSON", result.output)

    def test_report_unsupported_format(self):
        input_file = self.create_report_input()

        result = self.runner.invoke(
            app,
            [
                "report",
                str(input_file),
                "--format",
                "xml",
                "--output-dir",
                str(self.temp_path / "unsupported"),
            ],
        )

        self.assertEqual(result.exit_code, 1)
        self.assertIn("Unsupported", result.output)


if __name__ == "__main__":
    unittest.main()
