"""
Badge Connector — fetches physical access events from the access control system.

Live mode  : calls the badge/access-control REST API
Mock mode  : returns realistic synthetic events
Fallback   : if BADGE_API_BASE / BADGE_API_KEY are not set the source FAILS
             (fail-closed) unless --allow-mock-fallback was passed
"""

import requests
from datetime import datetime

from connectors.base import BaseConnector

_ENTRY_VALUES = {"in", "entry", "enter", "inbound", "ingress"}
_GRANTED_VALUES = {"granted", "ok", "success", "allowed", "true", "permit"}


class BadgeConnector(BaseConnector):
    """Fetches badge swipe events (entry/exit, door access)."""

    NAME     = "Badge Access"
    ENV_BASE = "BADGE_API_BASE"
    ENV_KEY  = "BADGE_API_KEY"
    LIMIT    = 1000

    # ── live ──────────────────────────────────────────────────────────────────
    def _live_fetch(self, username: str, since: datetime, now: datetime) -> list[dict]:
        url = f"{self.api_base}/access-events"
        params = {"employee_id": username, "since": since.isoformat(),
                  "limit": self.LIMIT}
        headers = {"X-API-Key": self.api_key}
        resp = requests.get(url, params=params, headers=headers, timeout=10)
        resp.raise_for_status()
        return self._process_records(resp.json().get("events", []))

    @classmethod
    def _normalise(cls, raw: dict) -> dict:
        if not isinstance(raw, dict):
            raise ValueError(f"record is not an object: {raw!r}")
        direction = str(raw.get("direction", "")).strip().lower()
        result = str(raw.get("access_result", "")).strip().lower()
        return {
            "timestamp": cls._clean_timestamp(raw.get("event_time", "")),
            "location":  cls._text(raw.get("door_name", raw.get("location")), "UNKNOWN"),
            "direction": "ENTRY" if direction in _ENTRY_VALUES else "EXIT",
            "result":    "GRANTED" if result in _GRANTED_VALUES else "DENIED",
        }

    # ── mock ──────────────────────────────────────────────────────────────────
    def _mock_data(self, username: str, since: datetime, now: datetime) -> list[dict]:
        rng = self._rng(username)

        # (window fraction, location, direction, result)
        schedule = [
            (0.05, "Main Lobby — Turnstile A",           "ENTRY", "GRANTED"),
            (0.06, "Floor 4 — Engineering Suite",        "ENTRY", "GRANTED"),
            (0.30, "Floor 4 — Engineering Suite",        "EXIT",  "GRANTED"),
            (0.31, "Cafeteria — Level 1",                "ENTRY", "GRANTED"),
            (0.38, "Cafeteria — Level 1",                "EXIT",  "GRANTED"),
            (0.39, "Floor 4 — Engineering Suite",        "ENTRY", "GRANTED"),
            # Suspicious: tried to access restricted server room
            (0.55, "Floor 3 — SERVER ROOM (RESTRICTED)", "ENTRY", "DENIED"),
            (0.56, "Floor 3 — SERVER ROOM (RESTRICTED)", "ENTRY", "DENIED"),
            # Late re-entry near the end of the window
            (0.88, "Main Lobby — Turnstile A",           "ENTRY", "GRANTED"),
            (0.90, "Floor 4 — Engineering Suite",        "ENTRY", "GRANTED"),
            (0.97, "Main Lobby — Turnstile A",           "EXIT",  "GRANTED"),
        ]
        events = [{
            "timestamp": self._mock_time(since, now, fraction, rng),
            "location":  loc,
            "direction": direction,
            "result":    result,
        } for fraction, loc, direction, result in schedule]
        return sorted(events, key=lambda x: x["timestamp"])
