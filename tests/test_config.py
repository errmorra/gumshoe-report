"""
Unit tests for TOML config loading and validation.
"""

import sys, os, unittest, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine.config import RiskConfig, load_config, ConfigError


def _write_toml(content: str) -> str:
    f = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False)
    f.write(content)
    f.close()
    return f.name


class TestLoadConfig(unittest.TestCase):
    def test_empty_file_yields_defaults(self):
        path = _write_toml("")
        self.addCleanup(os.unlink, path)
        self.assertEqual(load_config(path), RiskConfig())

    def test_overrides_applied(self):
        path = _write_toml(
            'upload_threshold_bytes = 10000000\n'
            'bulk_print_pages = 50\n'
            'after_hours_start = 18\n'
            'sensitive_keywords = ["blueprint", "merger"]\n'
        )
        self.addCleanup(os.unlink, path)
        cfg = load_config(path)
        self.assertEqual(cfg.upload_threshold_bytes, 10_000_000)
        self.assertEqual(cfg.bulk_print_pages, 50)
        self.assertEqual(cfg.after_hours_start, 18)
        self.assertEqual(cfg.sensitive_keywords, ("blueprint", "merger"))
        # untouched values keep their defaults
        self.assertEqual(cfg.after_hours_end, RiskConfig().after_hours_end)

    def test_unknown_key_rejected(self):
        path = _write_toml("upload_treshold_bytes = 1\n")  # typo
        self.addCleanup(os.unlink, path)
        with self.assertRaises(ConfigError):
            load_config(path)

    def test_invalid_hour_rejected(self):
        path = _write_toml("after_hours_start = 99\n")
        self.addCleanup(os.unlink, path)
        with self.assertRaises(ConfigError):
            load_config(path)

    def test_invalid_threshold_rejected(self):
        path = _write_toml("bulk_print_pages = -5\n")
        self.addCleanup(os.unlink, path)
        with self.assertRaises(ConfigError):
            load_config(path)

    def test_missing_file_raises_config_error(self):
        with self.assertRaises(ConfigError):
            load_config("/nonexistent/gumshoe.toml")

    def test_malformed_toml_raises_config_error(self):
        path = _write_toml("this is [not toml")
        self.addCleanup(os.unlink, path)
        with self.assertRaises(ConfigError):
            load_config(path)

    def test_example_config_in_repo_is_valid(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        example = os.path.join(repo_root, "gumshoe.example.toml")
        self.assertEqual(load_config(example), RiskConfig())


if __name__ == "__main__":
    unittest.main(verbosity=2)
