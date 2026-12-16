
import tempfile
import unittest
from pathlib import Path

from master_pentest.core.config import ConfigManager, ConfigError


class TestConfigManager(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.config_file = Path(self.temp_dir.name) / "settings.yaml"

    def tearDown(self):
        self.temp_dir.cleanup()

    def write_config(self, content):
        self.config_file.write_text(content, encoding="utf-8")

    def test_load_valid_config(self):
        self.write_config("""
safety:
  require_authorized_scope: true
  fail_closed: true
""")
        config = ConfigManager(str(self.config_file))

        self.assertEqual(
            config.get("safety", "max_subnet_addresses"),
            4096,
        )

    def test_reject_disabled_scope(self):
        self.write_config("""
safety:
  require_authorized_scope: false
""")
        with self.assertRaises(ConfigError):
            ConfigManager(str(self.config_file))

    def test_reject_disabled_fail_closed(self):
        self.write_config("""
safety:
  fail_closed: false
""")
        with self.assertRaises(ConfigError):
            ConfigManager(str(self.config_file))

    def test_reject_unknown_section(self):
        self.write_config("unknown_section: {}")
        with self.assertRaises(ConfigError):
            ConfigManager(str(self.config_file))

    def test_reject_invalid_timeout(self):
        self.write_config("""
safety:
  default_timeout_seconds: 0
""")
        with self.assertRaises(ConfigError):
            ConfigManager(str(self.config_file))

    def test_get_section_returns_copy(self):
        self.write_config("logging:\n  level: INFO\n")
        config = ConfigManager(str(self.config_file))
        section = config.get_section("logging")
        section["level"] = "DEBUG"

        self.assertEqual(config.get("logging", "level"), "INFO")


if __name__ == "__main__":
    unittest.main()
