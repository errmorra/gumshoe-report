"""
Tests for the CLI orchestration layer: filename sanitisation, --fail-on
logic, and a mock-mode end-to-end smoke test of PDF + JSON generation.
"""

import sys, os, json, glob, unittest, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import gumshoe
from gumshoe import safe_filename_part, fail_on_triggered, run_triage

# Keep test output readable when stdout is captured.
gumshoe.disable_colors()


class TestSafeFilename(unittest.TestCase):
    def test_normal_username_unchanged(self):
        self.assertEqual(safe_filename_part("jsmith"), "jsmith")
        self.assertEqual(safe_filename_part("j.smith@corp"), "j.smith@corp")

    def test_path_traversal_neutralised(self):
        self.assertNotIn("/",  safe_filename_part("../../etc/passwd"))
        self.assertNotIn("\\", safe_filename_part("..\\..\\evil"))
        self.assertFalse(safe_filename_part("../../etc/passwd").startswith("."))

    def test_empty_or_symbol_only_username_gets_placeholder(self):
        self.assertEqual(safe_filename_part("///"), "user")

    def test_length_capped(self):
        self.assertLessEqual(len(safe_filename_part("a" * 200)), 64)


class TestFailOn(unittest.TestCase):
    def test_thresholds(self):
        self.assertTrue(fail_on_triggered("CRITICAL", "critical"))
        self.assertTrue(fail_on_triggered("CRITICAL", "high"))
        self.assertTrue(fail_on_triggered("HIGH", "high"))
        self.assertFalse(fail_on_triggered("HIGH", "critical"))
        self.assertFalse(fail_on_triggered("MEDIUM", "high"))
        self.assertFalse(fail_on_triggered("CRITICAL", None))


class TestEndToEndMock(unittest.TestCase):
    def test_mock_triage_produces_pdf_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            risk_report = run_triage(
                username="jsmith", mock=True, output_dir=tmp,
                dump_json=True, hours=24,
            )

            pdfs = glob.glob(os.path.join(tmp, "gumshoe_jsmith_*.pdf"))
            self.assertEqual(len(pdfs), 1)
            self.assertGreater(os.path.getsize(pdfs[0]), 1000)

            jsons = glob.glob(os.path.join(tmp, "gumshoe_jsmith_*.json"))
            self.assertEqual(len(jsons), 1)
            with open(jsons[0]) as f:
                payload = json.load(f)

            for key in ("username", "generated", "window_hours", "sources",
                        "data_complete", "risk_score", "risk_level", "indicators",
                        "ad_events", "proxy_events", "badge_events", "print_jobs"):
                self.assertIn(key, payload)

            self.assertEqual(payload["window_hours"], 24)
            self.assertTrue(payload["data_complete"])
            self.assertEqual(
                {s["status"] for s in payload["sources"].values()}, {"mock"})
            self.assertEqual(payload["risk_score"], risk_report["risk_score"])
            # The demo dataset is designed to look suspicious.
            self.assertIn(risk_report["risk_level"], ("HIGH", "CRITICAL"))

    def test_hostile_username_stays_inside_output_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            outdir = os.path.join(tmp, "out")
            run_triage(username="../escape", mock=True, output_dir=outdir, hours=24)
            outputs = os.listdir(outdir)
            self.assertEqual(len(outputs), 1)
            self.assertTrue(outputs[0].startswith("gumshoe_escape_"))
            # nothing escaped into the parent directory
            self.assertEqual(sorted(os.listdir(tmp)), ["out"])

    def test_custom_window_hours_in_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_triage(username="jdoe", mock=True, output_dir=tmp,
                       dump_json=True, hours=72)
            json_file = glob.glob(os.path.join(tmp, "*.json"))[0]
            with open(json_file) as f:
                self.assertEqual(json.load(f)["window_hours"], 72)


if __name__ == "__main__":
    unittest.main(verbosity=2)
