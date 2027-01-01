"""
Base Connector — shared fetch logic for all data-source connectors.

Behaviour (matches the README contract):
  * mock=True              → synthetic data            (status: "mock")
  * live, env vars missing → FAILED, empty data        (status: "failed")
    ...unless allow_mock_fallback=True, in which case synthetic data is
    substituted and clearly flagged                 (status: "mock-fallback")
  * live, API reachable    → normalised live events    (status: "ok")
  * live, API error        → empty list, error stored  (status: "failed")

Fail-closed is the default: an unconfigured connector must never mix
fabricated, incriminating synthetic events into a real investigation.

After fetch() returns, ``connector.status`` / ``connector.error`` describe
what happened, ``connector.dropped_records`` counts malformed records that
were skipped, and ``connector.truncated`` flags that the API returned a
full page (exactly the connector's limit), so results may be incomplete.
Callers surface all of this instead of silently producing a low score.

Timestamps: vendor timestamps carrying a timezone are converted to local
time; naive vendor timestamps are assumed to already be local. Events are
stored in the canonical naive-local '%Y-%m-%d %H:%M:%S' format. Live
events are filtered client-side to the [since, now] window.
"""

import hashlib
import os
import random
import requests
from datetime import datetime, timedelta

TIMESTAMP_FMT = "%Y-%m-%d %H:%M:%S"


def _as_local(dt: datetime) -> datetime:
    """Return *dt* as an aware local datetime (naive input assumed local)."""
    return dt.astimezone()


class BaseConnector:
    """Shared plumbing for live/mock fetching with per-source status."""

    NAME     = "base"     # human-readable source name
    ENV_BASE = ""         # env var holding the API base URL
    ENV_KEY  = ""         # env var holding the API key
    LIMIT    = None       # max records requested per fetch (truncation check)

    def __init__(self, mock: bool = False, allow_mock_fallback: bool = False):
        self.mock     = mock
        self.allow_mock_fallback = allow_mock_fallback
        self.api_base = os.getenv(self.ENV_BASE, "") if self.ENV_BASE else ""
        self.api_key  = os.getenv(self.ENV_KEY, "")  if self.ENV_KEY  else ""
        self.status   = "pending"
        self.error    = None
        self.dropped_records = 0
        self.truncated = False
        self._window = None  # (since, now) aware local datetimes during fetch

    @property
    def configured(self) -> bool:
        """True when both API env vars are set."""
        return bool(self.api_base and self.api_key)

    # ── public ────────────────────────────────────────────────────────────────
    def fetch(self, username: str, since: datetime,
              now: datetime | None = None) -> list[dict]:
        """Return normalised event dicts for *username* in [since, now].

        Never raises for API problems; sets self.status / self.error instead.
        """
        now = _as_local(now) if now is not None else datetime.now().astimezone()
        since = _as_local(since)
        self._window = (since, now)
        self.error = None
        self.dropped_records = 0
        self.truncated = False

        if self.mock:
            self.status = "mock"
            return self._mock_data(username, since, now)

        if not self.configured:
            if self.allow_mock_fallback:
                self.status = "mock-fallback"
                self.error  = f"{self.ENV_BASE} / {self.ENV_KEY} not set"
                return self._mock_data(username, since, now)
            self.status = "failed"
            self.error  = (f"{self.ENV_BASE} / {self.ENV_KEY} not set "
                           "(mock fallback disabled; pass --allow-mock-fallback "
                           "to use simulated data)")
            return []

        try:
            events = self._live_fetch(username, since, now)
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

    # ── record processing for subclasses ──────────────────────────────────────
    def _process_records(self, raw_records) -> list[dict]:
        """Normalise raw API records with per-record error isolation.

        Malformed records (bad types, unparseable timestamps) are dropped
        and counted in ``self.dropped_records`` instead of failing the whole
        source. Events outside the [since, now] window are filtered out.
        Returning a full page (len == LIMIT) sets ``self.truncated``.
        """
        if not isinstance(raw_records, list):
            raise ValueError(f"expected a list of records, got {type(raw_records).__name__}")
        if self.LIMIT and len(raw_records) >= self.LIMIT:
            self.truncated = True
        since, now = self._window
        events = []
        for raw in raw_records:
            try:
                event = self._normalise(raw)
                ts = self._parse_timestamp(event["timestamp"])
                if ts is None:
                    raise ValueError(f"unparseable timestamp {event['timestamp']!r}")
            except (ValueError, KeyError, TypeError, AttributeError):
                self.dropped_records += 1
                continue
            if since <= ts <= now:
                events.append(event)
        return sorted(events, key=lambda e: e["timestamp"])

    # ── helpers for subclasses ────────────────────────────────────────────────
    @staticmethod
    def _clean_timestamp(value) -> str:
        """Normalise vendor timestamps to canonical naive-local format.

        Timezone-aware inputs (ISO 8601 with 'Z' or an offset, aware
        datetime objects) are converted to local time first — the offset
        is never silently dropped. Naive inputs are assumed local.
        Unknown formats are returned raw; _process_records drops them.
        """
        if isinstance(value, datetime):
            return _as_local(value).strftime(TIMESTAMP_FMT)
        text = str(value or "").strip()
        if not text:
            return ""
        try:
            return datetime.strptime(text, TIMESTAMP_FMT).strftime(TIMESTAMP_FMT)
        except ValueError:
            pass
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return text  # unknown format: keep raw; caller drops + counts it
        return _as_local(parsed).strftime(TIMESTAMP_FMT)

    @staticmethod
    def _parse_timestamp(text) -> datetime | None:
        """Parse a canonical/ISO timestamp to an aware local datetime."""
        if isinstance(text, datetime):
            return _as_local(text)
        text = str(text or "").strip()
        if not text:
            return None
        try:
            return _as_local(datetime.strptime(text, TIMESTAMP_FMT))
        except ValueError:
            pass
        try:
            return _as_local(datetime.fromisoformat(text.replace("Z", "+00:00")))
        except ValueError:
            return None

    @staticmethod
    def _text(value, default: str = "") -> str:
        return default if value is None else str(value)

    @staticmethod
    def _int_value(value, field: str) -> int:
        """Coerce a vendor numeric field to int or raise ValueError."""
        if isinstance(value, bool) or value is None:
            raise ValueError(f"{field} is not a number: {value!r}")
        if isinstance(value, float) and not value.is_integer():
            raise ValueError(f"{field} is not a whole number: {value!r}")
        try:
            return int(value)
        except (TypeError, ValueError):
            raise ValueError(f"{field} is not a number: {value!r}") from None

    def _rng(self, username: str) -> random.Random:
        """Per-connector RNG seeded stably (hashlib, not hash()) so mock
        data is identical across runs/processes and threads never race on
        the global random state."""
        seed = int.from_bytes(
            hashlib.sha256(f"{self.NAME}:{username}".encode()).digest()[:8], "big")
        return random.Random(seed)

    @staticmethod
    def _mock_time(since: datetime, now: datetime, fraction: float,
                   rng: random.Random) -> str:
        """A mock event time at *fraction* of the window, with small jitter,
        always clamped inside [since, now] — never in the future."""
        span = max((now - since).total_seconds(), 0)
        jitter = rng.uniform(0, min(60.0, span * 0.01)) if span else 0
        t = since + timedelta(seconds=span * fraction + jitter)
        t = min(max(t, since), now)
        return t.strftime(TIMESTAMP_FMT)

    # ── to be implemented by subclasses ───────────────────────────────────────
    def _live_fetch(self, username: str, since: datetime, now: datetime) -> list[dict]:
        raise NotImplementedError

    def _mock_data(self, username: str, since: datetime, now: datetime) -> list[dict]:
        raise NotImplementedError

    @classmethod
    def _normalise(cls, raw: dict) -> dict:
        raise NotImplementedError
