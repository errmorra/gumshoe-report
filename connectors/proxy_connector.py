"""
Proxy Connector — fetches web browsing history from the corporate proxy / CASB.

Live mode  : calls your proxy/CASB REST API (configure via env vars)
Mock mode  : returns a realistic synthetic dataset for the target user
Fallback   : if PROXY_API_BASE / PROXY_API_KEY are not set the source FAILS
             (fail-closed) unless --allow-mock-fallback was passed
"""

import requests
from datetime import datetime

from connectors.base import BaseConnector


class ProxyConnector(BaseConnector):
    """Fetches web proxy events (URLs visited, data transferred)."""

    NAME     = "Web Proxy"
    ENV_BASE = "PROXY_API_BASE"
    ENV_KEY  = "PROXY_API_KEY"
    LIMIT    = 1000

    # ── live ──────────────────────────────────────────────────────────────────
    def _live_fetch(self, username: str, since: datetime, now: datetime) -> list[dict]:
        url = f"{self.api_base}/logs"
        params = {"user": username, "from": since.isoformat(), "limit": self.LIMIT}
        headers = {"Authorization": f"Bearer {self.api_key}"}
        resp = requests.get(url, params=params, headers=headers, timeout=15)
        resp.raise_for_status()
        return self._process_records(resp.json().get("records", []))

    @classmethod
    def _normalise(cls, raw: dict) -> dict:
        if not isinstance(raw, dict):
            raise ValueError(f"record is not an object: {raw!r}")
        return {
            "timestamp":          cls._clean_timestamp(raw.get("time", "")),
            "domain":             cls._text(raw.get("host", raw.get("domain")), ""),
            "category":           cls._text(raw.get("category"), "Uncategorized"),
            "bytes_transferred":  cls._int_value(raw.get("bytes", 0), "bytes"),
        }

    # ── mock ──────────────────────────────────────────────────────────────────
    def _mock_data(self, username: str, since: datetime, now: datetime) -> list[dict]:
        rng = self._rng(username)

        # (domain, category, typical_bytes)
        normal_sites = [
            ("confluence.internal",     "Business",      45_000),
            ("jira.internal",           "Business",      32_000),
            ("mail.google.com",         "Email",         12_000),
            ("docs.google.com",         "Productivity",  25_000),
            ("stackoverflow.com",       "Developer",     18_000),
            ("slack.com",               "Collaboration", 55_000),
            ("github.com",              "Developer",     40_000),
            ("news.bbc.com",            "News",           8_000),
        ]
        suspicious_sites = [
            ("mega.nz",                  "Cloud Storage",  250_000_000),  # huge upload!
            ("tor2web.org",              "Anonymizer",       4_000),
            ("pastebin.com",             "File Sharing",    12_000),
            ("protonmail.com",           "Email",           15_000),
            ("wetransfer.com",           "File Sharing",   185_000_000),  # large transfer
        ]

        sites = normal_sites + suspicious_sites
        events = []
        for i, (domain, cat, typical) in enumerate(sites):
            fraction = 0.04 + 0.92 * i / (len(sites) - 1)
            jitter = rng.randint(-5000, 5000) if typical < 1_000_000 else 0
            events.append({
                "timestamp":         self._mock_time(since, now, fraction, rng),
                "domain":            domain,
                "category":          cat,
                "bytes_transferred": max(typical + jitter, 0),
            })

        return sorted(events, key=lambda x: x["timestamp"])
