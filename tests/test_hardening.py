"""
Regression tests for the v1.1 hardening fixes: output escaping, fail-closed
mock fallback, config validation, normalisation, timezones, mock window /
determinism, truncation + window filtering, and the external-IP policy.
All network access is mocked.
"""

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import gumshoe
from gumshoe import clean_text, run_triage
from connectors.base import BaseConnector
from connectors.ad_connector import ADConnector
from connectors.proxy_connector import ProxyConnector
from connectors.badge_connector import BadgeConnector
from connectors.printer_connector import PrinterConnector
from engine.config import load_config, ConfigError
from engine.risk_engine import RiskEngine
from reports.pdf_report import _esc, generate_pdf_report

gumshoe.disable_colors()

ALL_CONNECTORS = [ADConnector, ProxyConnector, BadgeConnector, PrinterConnector]
ENV = {
    "AD_API_BASE": "https://siem.example/api", "AD_API_KEY": "k",
    "PROXY_API_BASE": "https://proxy.example/api", "PROXY_API_KEY": "k",
    "BADGE_API_BASE": "https://badge.example/api", "BADGE_API_KEY": "k",
    "PRINT_API_BASE": "https://print.example/api", "PRINT_API_KEY": "k",
}
NOW = datetime.now().astimezone()
SINCE = NOW - timedelta(hours=24)


class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


@contextlib.contextmanager
def _tz(name):
    old = os.environ.get("TZ")
    os.environ["TZ"] = name
    time.tzset()
    try:
        yield
    finally:
        if old is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = old
        time.tzset()


def _recent(hours_ago=1):
    return (datetime.now() - timedelta(hours=hours_ago)).strftime("%Y-%m-%d %H:%M:%S")


# ── 1. Output escaping ────────────────────────────────────────────────────────

class TestPdfEscaping(unittest.TestCase):
    def test_esc_neutralises_markup(self):
        self.assertEqual(_esc('a<b>&"c"'), "a&lt;b&gt;&amp;&quot;c&quot;")
        self.assertEqual(_esc("x\x00\x1b[31my"), "x[31my")

    def test_markup_payloads_generate_pdf_without_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.pdf")
            generate_pdf_report(
                username="a<b>&test",
                since=SINCE,
                ad_data=[{"timestamp": _recent(), "workstation": "<b>WKS</b>",
                          "source_ip": "10.0.0.1", "result": "SUCCESS",
                          "mfa_used": True}],
                proxy_data=[{"timestamp": _recent(),
                             "domain": "x</font><b>INJECTED",
                             "category": "Business", "bytes_transferred": 10}],
                badge_data=[{"timestamp": _recent(), "location": "Floor <1> & 2",
                             "direction": "ENTRY", "result": "GRANTED"}],
                printer_data=[{"timestamp": _recent(), "printer": "P<1>",
                               "document_name": "Q&A <draft>.pdf",
                               "pages": 1, "copies": 1}],
                risk_report={"risk_score": 10, "risk_level": "LOW",
                             "indicators": [{"severity": "HIGH",
                                             "category": "Test <x>",
                                             "description": "bad <b>thing</b> & stuff"}]},
                output_path=path,
                source_status={"ad": {"name": "AD <Logins>", "status": "failed",
                                      "events": 0, "error": "boom <b>&</b>",
                                      "dropped_records": 2, "truncated": True}},
            )
            self.assertGreater(os.path.getsize(path), 1000)


class TestTerminalSanitising(unittest.TestCase):
    def test_clean_text_strips_ansi_and_controls(self):
        self.assertEqual(clean_text("\x1b[31mEVIL\x1b[0m\x07"), "EVIL")
        self.assertEqual(clean_text("plain text"), "plain text")

    def test_print_proxy_output_has_no_escape_sequences(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            gumshoe.print_proxy([{
                "timestamp": _recent(), "domain": "\x1b[31mevil.example\x1b[0m",
                "category": "Business", "bytes_transferred": 5}])
        self.assertNotIn("\x1b", buf.getvalue())
        self.assertIn("evil.example", buf.getvalue())


# ── 2. Fail-closed mock fallback ──────────────────────────────────────────────

class TestFailClosedFallback(unittest.TestCase):
    def test_live_triage_without_env_fails_all_sources(self):
        with patch.dict(os.environ, {}, clear=True), \
                tempfile.TemporaryDirectory() as tmp:
            with contextlib.redirect_stdout(io.StringIO()):
                report = run_triage("jsmith", mock=False, output_dir=tmp,
                                    dump_json=True)
            self.assertEqual(report["risk_score"], 0)
            payload = json.load(open(os.path.join(
                tmp, os.listdir(tmp)[0] if False else
                [f for f in os.listdir(tmp) if f.endswith(".json")][0])))
            self.assertFalse(payload["data_complete"])
            self.assertEqual({s["status"] for s in payload["sources"].values()},
                             {"failed"})

    def test_allow_mock_fallback_threads_through_run_triage(self):
        with patch.dict(os.environ, {}, clear=True), \
                tempfile.TemporaryDirectory() as tmp:
            with contextlib.redirect_stdout(io.StringIO()):
                run_triage("jsmith", mock=False, output_dir=tmp, dump_json=True,
                           allow_mock_fallback=True)
            payload = json.load(open(os.path.join(
                tmp, [f for f in os.listdir(tmp) if f.endswith(".json")][0])))
            self.assertEqual({s["status"] for s in payload["sources"].values()},
                             {"mock-fallback"})


# ── 3. Config validation ──────────────────────────────────────────────────────

def _load_toml(content):
    f = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False)
    f.write(content)
    f.close()
    try:
        return load_config(f.name)
    finally:
        os.unlink(f.name)


class TestConfigValidation(unittest.TestCase):
    def test_bare_string_keyword_list_rejected(self):
        with self.assertRaises(ConfigError):
            _load_toml('sensitive_keywords = "confidential"\n')
        with self.assertRaises(ConfigError):
            _load_toml('exfil_categories = "Anonymizer"\n')

    def test_list_with_non_string_rejected(self):
        with self.assertRaises(ConfigError):
            _load_toml("sensitive_keywords = [1, 2]\n")

    def test_booleans_are_not_ints(self):
        with self.assertRaises(ConfigError):
            _load_toml("after_hours_start = true\n")
        with self.assertRaises(ConfigError):
            _load_toml("bulk_print_pages = true\n")

    def test_after_hours_start_must_exceed_end(self):
        with self.assertRaises(ConfigError):
            _load_toml("after_hours_start = 6\nafter_hours_end = 20\n")
        with self.assertRaises(ConfigError):
            _load_toml("after_hours_start = 18\nafter_hours_end = 18\n")
        cfg = _load_toml("after_hours_start = 18\nafter_hours_end = 8\n")
        self.assertEqual((cfg.after_hours_start, cfg.after_hours_end), (18, 8))


# ── 4. Normalisation ──────────────────────────────────────────────────────────

class TestNormalisation(unittest.TestCase):
    def test_ad_case_insensitive_and_mfa_variants(self):
        for result, expected in [("Success", "SUCCESS"), ("SUCCESS", "SUCCESS"),
                                 ("0x0", "SUCCESS"), (0, "SUCCESS"),
                                 ("Failure", "FAILURE"), ("denied", "FAILURE")]:
            e = ADConnector._normalise({"logon_result": result})
            self.assertEqual(e["result"], expected, result)
        for mfa, expected in [(False, False), (0, False), ("false", False),
                              ("none", False), (None, False), ("", False),
                              (True, True), ("push", True), ("TOTP", True)]:
            e = ADConnector._normalise({"logon_result": "success",
                                        "mfa_method": mfa})
            self.assertEqual(e["mfa_used"], expected, repr(mfa))

    def test_badge_case_insensitive(self):
        e = BadgeConnector._normalise({"direction": "Entry",
                                       "access_result": "Granted"})
        self.assertEqual((e["direction"], e["result"]), ("ENTRY", "GRANTED"))
        e = BadgeConnector._normalise({"direction": "OUT",
                                       "access_result": "DENIED"})
        self.assertEqual((e["direction"], e["result"]), ("EXIT", "DENIED"))

    def test_malformed_records_dropped_not_fatal(self):
        payload = {"records": [
            {"time": _recent(), "host": "ok.example", "category": "Business",
             "bytes": 100},
            {"time": _recent(), "host": "bad.example", "bytes": "1.5MB"},
            "not-a-record",
            {"time": "weird-vendor-format", "host": "bad2.example", "bytes": 5},
        ]}
        with patch.dict(os.environ, ENV, clear=True), \
                patch("connectors.proxy_connector.requests.get",
                      return_value=_FakeResponse(payload)):
            conn = ProxyConnector(mock=False)
            events = conn.fetch("jsmith", SINCE, NOW)
        self.assertEqual(conn.status, "ok")
        self.assertEqual([e["domain"] for e in events], ["ok.example"])
        self.assertEqual(conn.dropped_records, 3)

    def test_printer_null_pages_dropped(self):
        payload = {"jobs": [
            {"submitted_at": _recent(), "document": "a.pdf",
             "total_pages": None, "copies": 1},
            {"submitted_at": _recent(), "document": "b.pdf",
             "total_pages": 3, "copies": 1},
        ]}
        with patch.dict(os.environ, ENV, clear=True), \
                patch("connectors.printer_connector.requests.get",
                      return_value=_FakeResponse(payload)):
            conn = PrinterConnector(mock=False)
            events = conn.fetch("jsmith", SINCE, NOW)
        self.assertEqual([e["document_name"] for e in events], ["b.pdf"])
        self.assertEqual(conn.dropped_records, 1)


# ── 5. Timezones ──────────────────────────────────────────────────────────────

@unittest.skipUnless(hasattr(time, "tzset"), "requires tzset")
class TestTimezones(unittest.TestCase):
    def test_aware_timestamps_converted_to_local(self):
        with _tz("America/Chicago"):  # CDT = UTC-5 in June
            clean = BaseConnector._clean_timestamp
            self.assertEqual(clean("2026-06-11T02:00:00Z"),
                             "2026-06-10 21:00:00")
            self.assertEqual(clean("2026-06-11T09:30:00+02:00"),
                             "2026-06-11 02:30:00")
            self.assertEqual(clean(datetime(2026, 6, 11, 2, 0,
                                            tzinfo=timezone.utc)),
                             "2026-06-10 21:00:00")
            # Naive inputs are assumed local and pass through unchanged.
            self.assertEqual(clean("2026-06-11T09:30:00"),
                             "2026-06-11 09:30:00")

    def test_engine_after_hours_uses_local_hour(self):
        with _tz("America/Chicago"):
            engine = RiskEngine()
            # 00:30 UTC = 19:30 CDT (business hours); naive reading of the
            # UTC hour would wrongly flag it as after-hours.
            login = {"timestamp": "2026-06-12T00:30:00Z",
                     "workstation": "W", "source_ip": "10.0.0.1",
                     "result": "SUCCESS", "mfa_used": True}
            self.assertEqual(engine.score("u", [login], [], [], [])["risk_score"], 0)

    def test_since_sent_to_api_with_tz_offset(self):
        captured = {}

        def fake_get(url, params=None, headers=None, timeout=None):
            captured.update(params or {})
            return _FakeResponse({"events": []})

        with patch.dict(os.environ, ENV, clear=True), \
                patch("connectors.ad_connector.requests.get", side_effect=fake_get):
            ADConnector(mock=False).fetch("jsmith", SINCE, NOW)
        self.assertRegex(captured["since"], r"[+-]\d{2}:\d{2}$")


# ── 6. Mock window + determinism ──────────────────────────────────────────────

class TestMockWindow(unittest.TestCase):
    def test_mock_events_inside_one_hour_window(self):
        now = datetime.now().astimezone()
        since = now - timedelta(hours=1)
        for cls in ALL_CONNECTORS:
            events = cls(mock=True).fetch("jsmith", since, now)
            self.assertGreater(len(events), 0, cls.__name__)
            for e in events:
                ts = datetime.strptime(e["timestamp"], "%Y-%m-%d %H:%M:%S")
                self.assertGreaterEqual(ts, since.replace(tzinfo=None), cls.__name__)
                self.assertLessEqual(ts, now.replace(tzinfo=None), cls.__name__)

    def test_mock_deterministic_across_processes(self):
        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        code = (
            "import json; from datetime import datetime, timedelta, timezone;"
            "from connectors.ad_connector import ADConnector;"
            "now = datetime(2027, 1, 1, 15, 0, tzinfo=timezone.utc);"
            "print(json.dumps(ADConnector(mock=True).fetch("
            "'jsmith', now - timedelta(hours=24), now)))"
        )
        outputs = [subprocess.run([sys.executable, "-c", code], cwd=repo,
                                  capture_output=True, text=True, check=True).stdout
                   for _ in range(2)]
        self.assertEqual(outputs[0], outputs[1])
        now = datetime(2027, 1, 1, 15, 0, tzinfo=timezone.utc)
        in_process = ADConnector(mock=True).fetch(
            "jsmith", now - timedelta(hours=24), now)
        self.assertEqual(json.loads(outputs[0]), in_process)


# ── 7. Truncation + window filtering ──────────────────────────────────────────

class TestTruncationAndWindow(unittest.TestCase):
    def test_full_page_flags_truncation(self):
        record = {"event_time": _recent(), "computer_name": "W",
                  "ip_address": "10.0.0.1", "logon_result": "success",
                  "mfa_method": "push"}
        payload = {"events": [dict(record) for _ in range(ADConnector.LIMIT)]}
        with patch.dict(os.environ, ENV, clear=True), \
                patch("connectors.ad_connector.requests.get",
                      return_value=_FakeResponse(payload)):
            conn = ADConnector(mock=False)
            events = conn.fetch("jsmith", SINCE, NOW)
        self.assertTrue(conn.truncated)
        self.assertEqual(len(events), ADConnector.LIMIT)

    def test_badge_and_printer_send_limits(self):
        for cls, module, key in [
                (BadgeConnector, "connectors.badge_connector", "events"),
                (PrinterConnector, "connectors.printer_connector", "jobs")]:
            captured = {}

            def fake_get(url, params=None, headers=None, timeout=None):
                captured.update(params or {})
                return _FakeResponse({key: []})

            with patch.dict(os.environ, ENV, clear=True), \
                    patch(f"{module}.requests.get", side_effect=fake_get):
                conn = cls(mock=False)
                conn.fetch("jsmith", SINCE, NOW)
            self.assertEqual(captured.get("limit"), cls.LIMIT, cls.__name__)
            self.assertFalse(conn.truncated)

    def test_live_events_filtered_to_window(self):
        def rec(hours_ago):
            return {"event_time": _recent(hours_ago), "computer_name": "W",
                    "ip_address": "10.0.0.1", "logon_result": "success",
                    "mfa_method": "push"}

        payload = {"events": [rec(100), rec(1), rec(-5)]}  # old, in, future
        with patch.dict(os.environ, ENV, clear=True), \
                patch("connectors.ad_connector.requests.get",
                      return_value=_FakeResponse(payload)):
            conn = ADConnector(mock=False)
            events = conn.fetch("jsmith", SINCE, NOW)
        self.assertEqual(len(events), 1)
        self.assertEqual(conn.dropped_records, 0)


# ── 8. External-IP policy ─────────────────────────────────────────────────────

class TestExternalIpPolicy(unittest.TestCase):
    def test_internal_ranges(self):
        for ip in ("10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.1.1",
                   "127.0.0.1", "169.254.1.1", "100.64.1.1", "100.127.0.1",
                   "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1"):
            self.assertTrue(RiskEngine._is_internal_ip(ip), ip)

    def test_everything_else_is_not_internal(self):
        for ip in ("8.8.8.8", "172.5.1.1", "192.0.2.9", "198.51.100.9",
                   "203.0.113.9", "240.0.0.1", "0.0.0.0", "", "not-an-ip",
                   None, "100.128.0.1"):
            self.assertFalse(RiskEngine._is_internal_ip(ip), repr(ip))

    def test_indicator_wording_does_not_overclaim(self):
        login = {"timestamp": _recent(), "workstation": "W", "source_ip": "",
                 "result": "SUCCESS", "mfa_used": True}
        report = RiskEngine().score("u", [login], [], [], [])
        descriptions = [i["description"] for i in report["indicators"]]
        self.assertTrue(any("outside internal ranges" in d
                            for d in descriptions), descriptions)


if __name__ == "__main__":
    unittest.main(verbosity=2)
