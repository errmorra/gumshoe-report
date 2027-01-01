"""
Risk Engine — scores a user's activity window and produces an indicator list.

Scoring bands:
  0–24  →  LOW
  25–49 →  MEDIUM
  50–74 →  HIGH
  75+   →  CRITICAL
"""

import ipaddress
from datetime import datetime

from engine.config import RiskConfig


class RiskEngine:
    """
    Stateless rule-based risk scorer.
    Each rule adds points to the total score (capped at 100).

    Thresholds and keyword lists come from a RiskConfig, so organisations
    can tune them via a TOML config file instead of editing code.
    """

    def __init__(self, config: RiskConfig | None = None):
        self.config = config or RiskConfig()

    def score(
        self,
        username: str,
        ad_data:      list[dict],
        proxy_data:   list[dict],
        badge_data:   list[dict],
        printer_data: list[dict],
    ) -> dict:
        cfg = self.config
        indicators = []
        total = 0

        # ── AD / Login rules ──────────────────────────────────────────────────
        failed_logins = [e for e in ad_data if e["result"] == "FAILURE"]
        if len(failed_logins) >= 3:
            total += 20
            indicators.append({
                "category":    "Authentication",
                "severity":    "HIGH",
                "description": f"{len(failed_logins)} failed login attempts in the window — possible brute-force.",
            })
        elif len(failed_logins) >= 1:
            total += 8
            indicators.append({
                "category":    "Authentication",
                "severity":    "MEDIUM",
                "description": f"{len(failed_logins)} failed login attempt(s) detected.",
            })

        successful_logins = [e for e in ad_data if e["result"] == "SUCCESS"]

        no_mfa = [e for e in successful_logins if not e.get("mfa_used")]
        if no_mfa:
            total += 15
            indicators.append({
                "category":    "Authentication",
                "severity":    "HIGH",
                "description": f"{len(no_mfa)} successful login(s) completed WITHOUT multi-factor authentication.",
            })

        external_logins = [e for e in successful_logins
                           if not self._is_internal_ip(e["source_ip"])]
        if external_logins:
            total += 20
            ips = ", ".join(str(e["source_ip"]) or "(missing)" for e in external_logins)
            indicators.append({
                "category":    "Authentication",
                "severity":    "HIGH",
                "description": f"Login from IP(s) outside internal ranges "
                               f"(external or unverifiable): {ips}.",
            })

        ah_logins = [e for e in successful_logins if self._after_hours(e["timestamp"])]
        if ah_logins:
            total += 10
            indicators.append({
                "category":    "Temporal",
                "severity":    "MEDIUM",
                "description": f"{len(ah_logins)} login(s) outside business hours "
                               f"(before {cfg.after_hours_end}:00 or after {cfg.after_hours_start}:00).",
            })

        # ── Proxy / Web rules ─────────────────────────────────────────────────
        exfil_categories = set(cfg.exfil_categories)
        exfil_sites = [e for e in proxy_data if e["category"] in exfil_categories]
        if exfil_sites:
            total += 15
            sites = ", ".join(e["domain"] for e in exfil_sites)
            indicators.append({
                "category":    "Web Activity",
                "severity":    "HIGH",
                "description": f"Visited high-risk exfiltration-category site(s): {sites}.",
            })

        large_uploads = [e for e in proxy_data
                         if e["bytes_transferred"] > cfg.upload_threshold_bytes]
        if large_uploads:
            total += 25
            total_mb     = sum(e["bytes_transferred"] for e in large_uploads) / 1_048_576
            threshold_mb = cfg.upload_threshold_bytes / 1_000_000
            indicators.append({
                "category":    "Data Transfer",
                "severity":    "HIGH",
                "description": f"Outbound data spike: {total_mb:,.0f} MB transferred to web "
                               f"(threshold: {threshold_mb:,.0f} MB).",
            })

        # ── Badge / Physical rules ────────────────────────────────────────────
        denied_access = [e for e in badge_data if e["result"] == "DENIED"]
        if denied_access:
            total += 15
            locs = ", ".join(e["location"] for e in denied_access)
            indicators.append({
                "category":    "Physical Access",
                "severity":    "HIGH",
                "description": f"Attempted access to restricted area(s): {locs}.",
            })

        # Only DENIED swipes at restricted locations add the extra penalty —
        # granted access to e.g. the server room is normal for authorised staff.
        restricted_kw = tuple(kw.upper() for kw in cfg.restricted_locations)
        restricted_denied = [e for e in denied_access
                             if any(kw in e["location"].upper() for kw in restricted_kw)]
        if restricted_denied:
            total += 5  # extra penalty on top of denied_access
            indicators.append({
                "category":    "Physical Access",
                "severity":    "MEDIUM",
                "description": "Denied badge swipe at a classified/restricted location.",
            })

        ah_badge = [e for e in badge_data if self._after_hours(e["timestamp"])]
        if ah_badge:
            total += 10
            indicators.append({
                "category":    "Physical Access",
                "severity":    "MEDIUM",
                "description": f"{len(ah_badge)} badge event(s) outside standard business hours.",
            })

        # ── Printing rules ────────────────────────────────────────────────────
        sensitive_kw = tuple(kw.lower() for kw in cfg.sensitive_keywords)
        sensitive_prints = [e for e in printer_data
                            if any(kw in e["document_name"].lower() for kw in sensitive_kw)]
        if sensitive_prints:
            total += 20
            docs = ", ".join(e["document_name"] for e in sensitive_prints)
            indicators.append({
                "category":    "Printing",
                "severity":    "HIGH",
                "description": f"Printed potentially sensitive document(s): {docs}.",
            })

        bulk_pages = sum(e["pages"] * e.get("copies", 1) for e in printer_data)
        if bulk_pages > cfg.bulk_print_pages:
            total += 15
            indicators.append({
                "category":    "Printing",
                "severity":    "MEDIUM",
                "description": f"Unusually high print volume: {bulk_pages} total pages "
                               f"(threshold: {cfg.bulk_print_pages}).",
            })

        ah_prints = [e for e in printer_data if self._after_hours(e["timestamp"])]
        if ah_prints:
            total += 10
            indicators.append({
                "category":    "Temporal",
                "severity":    "MEDIUM",
                "description": f"{len(ah_prints)} print job(s) submitted outside business hours.",
            })

        # ── Cross-source correlation rules ────────────────────────────────────
        # Successful logins while badge data shows the user never physically
        # entered the building — possible remote use of stolen credentials.
        # Only fires when badge data is present, so a missing/failed badge
        # source can't create a false positive.
        granted_entries = [e for e in badge_data
                           if e["result"] == "GRANTED" and e["direction"] == "ENTRY"]
        if badge_data and successful_logins and not granted_entries:
            total += 15
            indicators.append({
                "category":    "Correlation",
                "severity":    "HIGH",
                "description": f"{len(successful_logins)} successful login(s) with no granted badge "
                               "entry in the same window — possible credential theft or remote misuse.",
            })

        # Large outbound transfer combined with sensitive printing or
        # exfil-category browsing — classic data-staging pattern.
        if large_uploads and (sensitive_prints or exfil_sites):
            total += 10
            indicators.append({
                "category":    "Correlation",
                "severity":    "HIGH",
                "description": "Combined exfiltration pattern: large outbound transfer alongside "
                               "sensitive printing and/or exfil-category browsing.",
            })

        # ── Finalise ──────────────────────────────────────────────────────────
        total = min(total, 100)
        level = (
            "CRITICAL" if total >= 75 else
            "HIGH"     if total >= 50 else
            "MEDIUM"   if total >= 25 else
            "LOW"
        )

        return {
            "username":    username,
            "risk_score":  total,
            "risk_level":  level,
            "indicators":  indicators,
            "generated":   datetime.now().astimezone().isoformat(),
        }

    # ── helpers ───────────────────────────────────────────────────────────────
    # Explicit internal-range policy. ipaddress.is_private is NOT used: it
    # also covers documentation/reserved ranges, which must not be trusted.
    _INTERNAL_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in (
        "10.0.0.0/8",        # RFC 1918
        "172.16.0.0/12",     # RFC 1918
        "192.168.0.0/16",    # RFC 1918
        "127.0.0.0/8",       # loopback
        "169.254.0.0/16",    # link-local
        "100.64.0.0/10",     # CGNAT shared address space
        "::1/128",           # IPv6 loopback
        "fe80::/10",         # IPv6 link-local
        "fc00::/7",          # IPv6 unique-local
    ))

    @classmethod
    def _is_internal_ip(cls, ip_str) -> bool:
        """True only for RFC 1918 / loopback / link-local / CGNAT / ULA.

        Documentation (192.0.2.0/24, 203.0.113.0/24, ...), reserved,
        unspecified (0.0.0.0), missing, and unparseable addresses are NOT
        internal — unknown surfaces as an indicator rather than being
        silently trusted.
        """
        try:
            ip = ipaddress.ip_address(str(ip_str).strip())
        except ValueError:
            return False
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return any(ip.version == net.version and ip in net
                   for net in cls._INTERNAL_NETWORKS)

    @staticmethod
    def _parse_timestamp(timestamp_str: str) -> datetime | None:
        """Parse canonical/ISO 8601 timestamps; aware inputs are converted
        to local time so after-hours checks use the local hour."""
        try:
            return datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S")
        except (ValueError, TypeError):
            pass
        try:
            parsed = datetime.fromisoformat(str(timestamp_str).replace("Z", "+00:00"))
        except (ValueError, TypeError):
            return None
        return parsed.astimezone().replace(tzinfo=None) if parsed.tzinfo else parsed

    def _after_hours(self, timestamp_str: str) -> bool:
        dt = self._parse_timestamp(timestamp_str)
        if dt is None:
            return False
        return dt.hour >= self.config.after_hours_start or dt.hour < self.config.after_hours_end
