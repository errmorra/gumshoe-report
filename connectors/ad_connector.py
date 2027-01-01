"""
AD Connector — fetches login events from Active Directory / SIEM API.

Live mode  : calls your org's AD/SIEM REST endpoint (configure via env vars)
Mock mode  : returns a realistic synthetic dataset for the target user
Fallback   : if AD_API_BASE / AD_API_KEY are not set the source FAILS
             (fail-closed) unless --allow-mock-fallback was passed
"""

import requests
from datetime import datetime

from connectors.base import BaseConnector

_SUCCESS_VALUES = {"0x0", "0", "success", "succeeded", "ok", "true", "granted"}
_MFA_ABSENT = {"", "none", "false", "no", "0", "null"}


def _mfa_used(value) -> bool:
    """Explicit MFA interpretation: False/0/"false"/"none"/None mean no MFA;
    True or any non-empty method name (push, totp, ...) means MFA was used."""
    if value is None or value is False:
        return False
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value != 0
    return str(value).strip().lower() not in _MFA_ABSENT


class ADConnector(BaseConnector):
    """Fetches user login events from Active Directory / SIEM."""

    NAME     = "AD Logins"
    ENV_BASE = "AD_API_BASE"
    ENV_KEY  = "AD_API_KEY"
    LIMIT    = 500

    # ── live API ──────────────────────────────────────────────────────────────
    def _live_fetch(self, username: str, since: datetime, now: datetime) -> list[dict]:
        """
        Example call against a SIEM / AD event log API.
        Adapt the endpoint, headers, and JSON parsing to your environment.
        """
        url = f"{self.api_base}/events/logins"
        params = {
            "user":       username,
            "since":      since.isoformat(),  # includes tz offset
            "event_type": "logon,logoff,failed_logon",
            "limit":      self.LIMIT,
        }
        headers = {"X-API-Key": self.api_key, "Accept": "application/json"}

        resp = requests.get(url, params=params, headers=headers, timeout=10)
        resp.raise_for_status()
        return self._process_records(resp.json().get("events", []))

    @classmethod
    def _normalise(cls, raw: dict) -> dict:
        """Map vendor-specific field names to our schema (case-insensitive)."""
        if not isinstance(raw, dict):
            raise ValueError(f"record is not an object: {raw!r}")
        result = raw.get("logon_result")
        success = (result == 0 and not isinstance(result, bool)) or \
            str(result).strip().lower() in _SUCCESS_VALUES
        return {
            "timestamp":   cls._clean_timestamp(raw.get("event_time", raw.get("timestamp", ""))),
            "workstation": cls._text(raw.get("computer_name", raw.get("workstation")), "UNKNOWN"),
            "source_ip":   cls._text(raw.get("ip_address", raw.get("source_ip")), ""),
            "result":      "SUCCESS" if success else "FAILURE",
            "mfa_used":    _mfa_used(raw.get("mfa_method")),
        }

    # ── mock data ─────────────────────────────────────────────────────────────
    def _mock_data(self, username: str, since: datetime, now: datetime) -> list[dict]:
        """Synthetic login events spread across the window (deterministic)."""
        rng = self._rng(username)
        workstation = f"WKS-{username[:4].upper()}-01"

        # (window fraction, workstation, ip, result, mfa)
        schedule = [
            (0.05, workstation,    "10.0.1.42",      "SUCCESS", True),   # normal login
            (0.20, "RDP-SERVER-02", "10.0.2.17",     "FAILURE", False),  # wrong password?
            (0.85, "RDP-SERVER-02", "185.220.101.45", "SUCCESS", False), # external, no MFA
            (0.95, workstation,    "10.0.1.42",      "SUCCESS", True),   # normal logout
        ]
        events = [{
            "timestamp":   self._mock_time(since, now, fraction, rng),
            "workstation": ws,
            "source_ip":   ip,
            "result":      result,
            "mfa_used":    mfa,
        } for fraction, ws, ip, result, mfa in schedule]
        return sorted(events, key=lambda x: x["timestamp"])
