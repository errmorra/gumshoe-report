"""
Unit tests for the data-source connectors: mock data schema, env-var
fallback behaviour, live fetch error handling, and timestamp normalisation.
"""

import sys, os, unittest
from unittest.mock import patch
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from datetime import datetime, timedelta

import requests

from connectors.base import BaseConnector
from connectors.ad_connector import ADConnector
from connectors.proxy_connector import ProxyConnector
from connectors.badge_connector import BadgeConnector
from connectors.printer_connector import PrinterConnector

SINCE = datetime.now() - timedelta(hours=24)

ALL_CONNECTORS = [ADConnector, ProxyConnector, BadgeConnector, PrinterConnector]

EXPECTED_KEYS = {
    ADConnector:      {"timestamp", "workstation", "source_ip", "result", "mfa_used"},
    ProxyConnector:   {"timestamp", "domain", "category", "bytes_transferred"},
    BadgeConnector:   {"timestamp", "location", "direction", "result"},
    PrinterConnector: {"timestamp", "printer", "document_name", "pages", "copies"},
}


class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


class TestMockData(unittest.TestCase):
    def test_mock_mode_sets_status_and_schema(self):
        for cls in ALL_CONNECTORS:
            conn = cls(mock=True)
            events = conn.fetch("jsmith", SINCE)
            self.assertEqual(conn.status, "mock")
            self.assertGreater(len(events), 0, cls.__name__)
            for e in events:
                self.assertEqual(set(e), EXPECTED_KEYS[cls], cls.__name__)

    def test_mock_data_is_deterministic(self):
        now = SINCE + timedelta(hours=24)
        a = ADConnector(mock=True).fetch("jsmith", SINCE, now)
        b = ADConnector(mock=True).fetch("jsmith", SINCE, now)
        self.assertEqual(a, b)


class TestEnvFallback(unittest.TestCase):
    def test_unconfigured_live_mode_fails_closed_by_default(self):
        with patch.dict(os.environ, {}, clear=True):
            for cls in ALL_CONNECTORS:
                conn = cls(mock=False)
                events = conn.fetch("jsmith", SINCE)
                self.assertEqual(conn.status, "failed", cls.__name__)
                self.assertEqual(events, [], cls.__name__)
                self.assertIn("not set", conn.error)

    def test_partial_configuration_also_fails_closed(self):
        with patch.dict(os.environ, {"AD_API_BASE": "https://siem.example"}, clear=True):
            conn = ADConnector(mock=False)
            self.assertEqual(conn.fetch("jsmith", SINCE), [])
            self.assertEqual(conn.status, "failed")

    def test_mock_fallback_only_when_explicitly_allowed(self):
        with patch.dict(os.environ, {}, clear=True):
            for cls in ALL_CONNECTORS:
                conn = cls(mock=False, allow_mock_fallback=True)
                events = conn.fetch("jsmith", SINCE)
                self.assertEqual(conn.status, "mock-fallback", cls.__name__)
                self.assertGreater(len(events), 0, cls.__name__)
                self.assertIn("not set", conn.error)


class TestLiveFetch(unittest.TestCase):
    ENV = {
        "AD_API_BASE": "https://siem.example/api/v1", "AD_API_KEY": "k",
        "PROXY_API_BASE": "https://proxy.example/api", "PROXY_API_KEY": "k",
        "BADGE_API_BASE": "https://badge.example/api", "BADGE_API_KEY": "k",
        "PRINT_API_BASE": "https://print.example/api", "PRINT_API_KEY": "k",
    }

    def test_api_error_returns_empty_with_failed_status(self):
        modules = {
            ADConnector: "connectors.ad_connector",
            ProxyConnector: "connectors.proxy_connector",
            BadgeConnector: "connectors.badge_connector",
            PrinterConnector: "connectors.printer_connector",
        }
        with patch.dict(os.environ, self.ENV, clear=True):
            for cls, module in modules.items():
                with patch(f"{module}.requests.get",
                           side_effect=requests.ConnectionError("refused")):
                    conn = cls(mock=False)
                    events = conn.fetch("jsmith", SINCE)
                    self.assertEqual(events, [], cls.__name__)
                    self.assertEqual(conn.status, "failed", cls.__name__)
                    self.assertIn("refused", conn.error)

    def test_malformed_response_returns_empty_with_failed_status(self):
        with patch.dict(os.environ, self.ENV, clear=True):
            with patch("connectors.ad_connector.requests.get",
                       return_value=_FakeResponse("not-a-dict")):
                conn = ADConnector(mock=False)
                self.assertEqual(conn.fetch("jsmith", SINCE), [])
                self.assertEqual(conn.status, "failed")

    def test_successful_fetch_normalises_events(self):
        recent = (datetime.now() - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S")
        payload = {"events": [{
            "event_time":    recent,
            "computer_name": "WKS-01",
            "ip_address":    "203.0.113.7",
            "logon_result":  "success",
            "mfa_method":    "push",
        }]}
        with patch.dict(os.environ, self.ENV, clear=True):
            with patch("connectors.ad_connector.requests.get",
                       return_value=_FakeResponse(payload)):
                conn = ADConnector(mock=False)
                events = conn.fetch("jsmith", SINCE)
        self.assertEqual(conn.status, "ok")
        self.assertEqual(events, [{
            "timestamp":   recent.replace("T", " "),  # ISO 8601 normalised
            "workstation": "WKS-01",
            "source_ip":   "203.0.113.7",
            "result":      "SUCCESS",
            "mfa_used":    True,
        }])


class TestTimestampCleaning(unittest.TestCase):
    def test_formats(self):
        clean = BaseConnector._clean_timestamp
        self.assertEqual(clean("2026-06-11 09:30:00"),  "2026-06-11 09:30:00")
        self.assertEqual(clean("2026-06-11T09:30:00"),  "2026-06-11 09:30:00")
        # Aware inputs are converted to local time, not stripped (the
        # exact local result is covered with a fixed TZ in test_hardening).
        self.assertNotEqual(clean("2026-06-11T09:30:00Z"), "")
        self.assertEqual(clean(datetime(2026, 6, 11, 9, 30)), "2026-06-11 09:30:00")
        self.assertEqual(clean(""), "")
        self.assertEqual(clean(None), "")
        self.assertEqual(clean("weird-vendor-format"), "weird-vendor-format")


if __name__ == "__main__":
    unittest.main(verbosity=2)
