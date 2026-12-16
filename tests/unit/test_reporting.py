
"""Unit tests for JSON, CSV, and HTML report generation."""

import csv
import json
import tempfile
import unittest

from pathlib import Path

from master_pentest.modules.reporting.report_generator import (
    ReportError,
    ReportGenerator,
)


class TestReportGenerator(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.output_dir = Path(self.temp_dir.name)
        self.generator = ReportGenerator(self.output_dir)

        self.data = {
            "metadata": {
                "target": "192.0.2.0/24",
                "scan_type": "authorized-network-assessment",
            },
            "hosts": [
                {
                    "address": "192.0.2.10",
                    "state": "up",
                    "hostname": "lab-host",
                }
            ],
            "open_ports": [
                {
                    "address": "192.0.2.10",
                    "port": 443,
                    "state": "open",
                }
            ],
            "errors": [],
        }

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_generate_json_report(self):
        path = self.generator.generate(
            self.data,
            output_format="json",
            filename="test_report",
        )

        self.assertTrue(path.exists())

        report = json.loads(path.read_text(encoding="utf-8"))

        self.assertEqual(
            report["metadata"]["target"],
            "192.0.2.0/24",
        )
        self.assertEqual(report["summary"]["hosts_discovered"], 1)
        self.assertEqual(report["summary"]["open_ports_found"], 1)
        self.assertIn("generated_at", report["metadata"])

    def test_generate_csv_report(self):
        path = self.generator.generate(
            self.data,
            output_format="csv",
            filename="test_report",
        )

        self.assertTrue(path.exists())

        with path.open(
            newline="",
            encoding="utf-8",
        ) as csv_file:
            rows = list(csv.DictReader(csv_file))

        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["record_type"], "host")
        self.assertEqual(rows[1]["record_type"], "open_port")
        self.assertEqual(rows[1]["port"], "443")

    def test_generate_html_report(self):
        path = self.generator.generate(
            self.data,
            output_format="html",
            filename="test_report",
        )

        self.assertTrue(path.exists())

        content = path.read_text(encoding="utf-8")

        self.assertIn("<!DOCTYPE html>", content)
        self.assertIn("Network Assessment Report", content)
        self.assertIn("192.0.2.10", content)
        self.assertIn("443", content)

    def test_html_escapes_untrusted_values(self):
        data = {
            "metadata": {
                "target": '<script>alert("x")</script>',
            },
            "hosts": [],
            "open_ports": [],
            "errors": [],
        }

        path = self.generator.generate(
            data,
            output_format="html",
            filename="escaped_report",
        )

        content = path.read_text(encoding="utf-8")

        self.assertNotIn("<script>", content)
        self.assertIn("&lt;script&gt;", content)

    def test_reject_unsupported_format(self):
        with self.assertRaises(ReportError):
            self.generator.generate(
                self.data,
                output_format="pdf",
            )

    def test_reject_invalid_data_type(self):
        with self.assertRaises(ReportError):
            self.generator.generate(
                [],
                output_format="json",
            )

    def test_reject_invalid_hosts_structure(self):
        invalid_data = {
            "hosts": "not-a-list",
        }

        with self.assertRaises(ReportError):
            self.generator.generate(
                invalid_data,
                output_format="json",
            )

    def test_reject_invalid_host_entry(self):
        invalid_data = {
            "hosts": ["not-a-dictionary"],
        }

        with self.assertRaises(ReportError):
            self.generator.generate(
                invalid_data,
                output_format="json",
            )

    def test_reject_invalid_filename(self):
        with self.assertRaises(ReportError):
            self.generator.generate(
                self.data,
                output_format="json",
                filename="../outside",
            )

    def test_reject_empty_filename(self):
        with self.assertRaises(ReportError):
            self.generator.generate(
                self.data,
                output_format="json",
                filename="",
            )

    def test_case_insensitive_format(self):
        path = self.generator.generate(
            self.data,
            output_format="JSON",
            filename="uppercase_test",
        )

        self.assertTrue(path.exists())
        self.assertEqual(path.suffix, ".json")

    def test_empty_report(self):
        path = self.generator.generate(
            {},
            output_format="json",
            filename="empty_report",
        )

        report = json.loads(path.read_text(encoding="utf-8"))

        self.assertEqual(report["summary"]["hosts_discovered"], 0)
        self.assertEqual(report["summary"]["open_ports_found"], 0)
        self.assertEqual(report["summary"]["errors_count"], 0)


if __name__ == "__main__":
    unittest.main()
