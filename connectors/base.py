"""
Base Connector — shared fetch logic for all data-source connectors.

Behaviour (matches the README contract):
  * mock=True              → synthetic data            (status: "mock")
  * live, env vars missing → fall back to mock data    (status: "mock-fallback")
  * live, API reachable    → normalised live events    (status: "ok")
  * live, API error        → empty list, error stored  (status: "failed")

After fetch() returns, ``connector.status`` and ``connector.error`` describe
what happened so callers can flag incomplete data instead of silently
producing an artificially low risk score.
"""

import os
import requests
from datetime import datetime

TIMESTAMP_FMT = "%Y-%m-%d %H:%M:%S"


class BaseConnector:
    """Shared plumbing for live/mock fetching with per-source status."""

    NAME     = "base"     # human-readable source name
    ENV_BASE = ""         # env var holding the API base URL
    ENV_KEY  = ""         # env var holding the API key

    def __init__(self, mock: bool = False):
        self.mock     = mock
        self.api_base = os.getenv(self.ENV_BASE, "") if self.ENV_BASE else ""
        self.api_key  = os.getenv(self.ENV_KEY, "")  if self.ENV_KEY  else ""
        self.status   = "pending"
        self.error    = None

    @property
    def configured(self) -> bool:
        """True when both API env vars are set."""
        return bool(self.api_base and self.api_key)

    # ── public ────────────────────────────────────────────────────────────────
    def fetch(self, username: str, since: datetime) -> list[dict]:
        """Return normalised event dicts for *username* since *since*.

        Never raises for API problems; sets self.status / self.error instead.
        """
        if self.mock:
            self.status = "mock"
            return self._mock_data(username, since)

        if not self.configured:
            self.status = "mock-fallback"
            self.error  = f"{self.ENV_BASE} / {self.ENV_KEY} not set"
            return self._mock_data(username, since)

        try:
            events = self._live_fetch(username, since)
            self.status = "ok"
            return events
        except requests.RequestException as exc:
            self.status = "failed"
            self.error  = str(exc)
            return []
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            self.status = "failed"
            self.error  = f"unexpected API response format: {exc}"
            return []

    # ── helpers for subclasses ────────────────────────────────────────────────
    @staticmethod
    def _clean_timestamp(value) -> str:
        """Normalise vendor timestamps (ISO 8601, 'Z' suffix, datetime objects)
        to the canonical '%Y-%m-%d %H:%M:%S' format used everywhere else."""
        if isinstance(value, datetime):
            return value.strftime(TIMESTAMP_FMT)
        text = str(value or "").strip()
        if not text:
            return ""
        try:
            return datetime.strptime(text, TIMESTAMP_FMT).strftime(TIMESTAMP_FMT)
        except ValueError:
            pass
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00")).strftime(TIMESTAMP_FMT)
        except ValueError:
            return text  # unknown format: keep raw rather than dropping the event

    # ── to be implemented by subclasses ───────────────────────────────────────
    def _live_fetch(self, username: str, since: datetime) -> list[dict]:
        raise NotImplementedError

    def _mock_data(self, username: str, since: datetime) -> list[dict]:
        raise NotImplementedError
