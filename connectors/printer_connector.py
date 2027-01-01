"""
Printer Connector — fetches print-job records from the print management server.

Live mode  : calls PaperCut / PrintAudit / CUPS REST API
Mock mode  : returns synthetic print-job records
Fallback   : if PRINT_API_BASE / PRINT_API_KEY are not set the source FAILS
             (fail-closed) unless --allow-mock-fallback was passed
"""

import requests
from datetime import datetime

from connectors.base import BaseConnector


class PrinterConnector(BaseConnector):
    """Fetches print-job metadata (document name, page count, printer)."""

    NAME     = "Print Jobs"
    ENV_BASE = "PRINT_API_BASE"
    ENV_KEY  = "PRINT_API_KEY"
    LIMIT    = 1000

    # ── live ──────────────────────────────────────────────────────────────────
    def _live_fetch(self, username: str, since: datetime, now: datetime) -> list[dict]:
        url = f"{self.api_base}/jobs"
        params = {"username": username, "from_date": since.isoformat(),
                  "limit": self.LIMIT}
        headers = {"X-API-Key": self.api_key}
        resp = requests.get(url, params=params, headers=headers, timeout=10)
        resp.raise_for_status()
        return self._process_records(resp.json().get("jobs", []))

    @classmethod
    def _normalise(cls, raw: dict) -> dict:
        if not isinstance(raw, dict):
            raise ValueError(f"record is not an object: {raw!r}")
        return {
            "timestamp":     cls._clean_timestamp(raw.get("submitted_at", "")),
            "printer":       cls._text(raw.get("printer_name"), "UNKNOWN"),
            "document_name": cls._text(raw.get("document", raw.get("job_name")), "Unnamed"),
            "pages":         cls._int_value(raw.get("total_pages", 0), "total_pages"),
            "copies":        cls._int_value(raw.get("copies", 1), "copies"),
        }

    # ── mock ──────────────────────────────────────────────────────────────────
    def _mock_data(self, username: str, since: datetime, now: datetime) -> list[dict]:
        rng = self._rng(username)

        # (window fraction, printer, document, pages, copies)
        jobs = [
            (0.08, "HP-LaserJet-FL4", "Sprint-42-Planning.docx",           4,   1),
            (0.18, "HP-LaserJet-FL4", "Meeting-Agenda-Oct.docx",           2,   1),
            # Suspicious bulk print jobs
            (0.50, "HP-LaserJet-FL1", "Customer_Database_Export_FULL.pdf", 312, 1),
            (0.54, "HP-LaserJet-FL1", "SourceCode_Repository_Dump.pdf",    145, 2),
            (0.58, "HP-LaserJet-FL1", "Employee_SSN_Records_2024.pdf",     88,  1),
            # Late print near the end of the window
            (0.93, "HP-LaserJet-FL4", "Confidential_IP_Transfer.pdf",      55,  3),
        ]
        events = [{
            "timestamp":     self._mock_time(since, now, fraction, rng),
            "printer":       printer,
            "document_name": doc,
            "pages":         pages,
            "copies":        copies,
        } for fraction, printer, doc, pages, copies in jobs]
        return sorted(events, key=lambda x: x["timestamp"])
