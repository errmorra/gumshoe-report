#!/usr/bin/env python3
"""
=============================================================================
  GUMSHOE REPORT  v1.1
  Automated Insider Threat Triage — User Activity Aggregator
=============================================================================
  Pulls a configurable window of:  AD Logins | Web Proxy | Badge Swipes | Printing
  Outputs:  Terminal summary (color-coded) + PDF investigation report
=============================================================================
"""

import argparse
import json
import re
import sys
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

from connectors.ad_connector       import ADConnector
from connectors.proxy_connector    import ProxyConnector
from connectors.badge_connector    import BadgeConnector
from connectors.printer_connector  import PrinterConnector
from engine.risk_engine            import RiskEngine
from engine.config                 import RiskConfig, load_config, ConfigError
from reports.pdf_report            import generate_pdf_report

# ── ANSI colour helpers ──────────────────────────────────────────────────────
RESET   = "\033[0m"
BOLD    = "\033[1m"
RED     = "\033[91m"
YELLOW  = "\033[93m"
GREEN   = "\033[92m"
CYAN    = "\033[96m"
WHITE   = "\033[97m"
DIM     = "\033[2m"
MAGENTA = "\033[95m"

_COLOR_NAMES = ("RESET", "BOLD", "RED", "YELLOW", "GREEN", "CYAN", "WHITE", "DIM", "MAGENTA")


def disable_colors():
    """Blank out every ANSI escape so output is plain text."""
    for name in _COLOR_NAMES:
        globals()[name] = ""


_ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(value) -> str:
    """Strip ANSI escape sequences and control characters from log-derived
    fields before terminal display, so a hostile domain/document name
    cannot spoof or recolour the analyst's terminal output."""
    return _CONTROL_RE.sub("", _ANSI_RE.sub("", str(value)))


def safe_filename_part(username: str) -> str:
    """Sanitise a username for safe use inside output filenames
    (blocks path traversal like '../../etc/passwd')."""
    cleaned = re.sub(r"[^\w.@-]+", "_", username).strip("._-")
    return cleaned[:64] or "user"


def banner():
    print(f"""
{CYAN}{BOLD}╔══════════════════════════════════════════════════════════════════════╗
║   🔍  GUMSHOE REPORT  ·  v1.1                                        ║
║       Automated Insider Threat Triage — Activity Aggregator           ║
╚══════════════════════════════════════════════════════════════════════╝{RESET}
""")


def section_header(title: str):
    print(f"\n{CYAN}{BOLD}{'─'*64}{RESET}")
    print(f"{CYAN}{BOLD}  {title}{RESET}")
    print(f"{CYAN}{'─'*64}{RESET}")


def print_source_status(source_status: dict):
    """One line per data source so analysts can see exactly what was queried."""
    for source in source_status.values():
        count = f"{source['events']} event(s)"
        name = clean_text(source["name"])
        extras = []
        if source.get("dropped_records"):
            extras.append(f"{source['dropped_records']} malformed record(s) dropped")
        if source.get("truncated"):
            extras.append("may be truncated (full page returned)")
        suffix = f" {YELLOW}[{'; '.join(extras)}]{RESET}" if extras else ""
        if source["status"] == "ok":
            print(f"  {GREEN}✓{RESET} {name:<14} {count:<14} {DIM}(live){RESET}{suffix}")
        elif source["status"] == "mock":
            print(f"  {GREEN}✓{RESET} {name:<14} {count:<14} {DIM}(simulated){RESET}{suffix}")
        elif source["status"] == "mock-fallback":
            print(f"  {YELLOW}⚠{RESET} {name:<14} {count:<14} "
                  f"{YELLOW}(simulated fallback — {clean_text(source['error'])}){RESET}{suffix}")
        else:  # failed
            print(f"  {RED}✗{RESET} {name:<14} {RED}FAILED — {clean_text(source['error'])}{RESET}{suffix}")


def print_logins(logins: list):
    section_header("🔐  ACTIVE DIRECTORY — LOGIN EVENTS")
    if not logins:
        print(f"  {DIM}No login events in the investigation window.{RESET}")
        return
    print(f"  {'Timestamp':<22} {'Workstation':<20} {'IP Address':<18} {'Result':<10} {'MFA'}")
    print(f"  {'─'*22} {'─'*20} {'─'*18} {'─'*10} {'─'*5}")
    for e in logins:
        result_col = GREEN if e["result"] == "SUCCESS" else RED
        mfa_col    = GREEN if e.get("mfa_used") else YELLOW
        print(f"  {clean_text(e['timestamp']):<22} {clean_text(e['workstation']):<20} "
              f"{clean_text(e['source_ip']):<18} "
              f"{result_col}{clean_text(e['result']):<10}{RESET} "
              f"{mfa_col}{'YES' if e.get('mfa_used') else 'NO'}{RESET}")


def print_proxy(proxy: list):
    section_header("🌐  WEB PROXY — BROWSING HISTORY")
    if not proxy:
        print(f"  {DIM}No proxy events in the investigation window.{RESET}")
        return
    print(f"  {'Timestamp':<22} {'Domain':<35} {'Category':<20} {'Bytes':>9}")
    print(f"  {'─'*22} {'─'*35} {'─'*20} {'─'*9}")
    for e in proxy:
        cat_col = RED if e["category"] in ("Malware","Data Exfil","Hacking","Anonymizer") else (
                  YELLOW if e["category"] in ("Cloud Storage","File Sharing","Social Media") else RESET)
        print(f"  {clean_text(e['timestamp']):<22} {clean_text(e['domain'])[:34]:<35} "
              f"{cat_col}{clean_text(e['category']):<20}{RESET} {e['bytes_transferred']:>9,}")


def print_badge(badge: list):
    section_header("🏢  PHYSICAL ACCESS — BADGE SWIPES")
    if not badge:
        print(f"  {DIM}No badge swipe events in the investigation window.{RESET}")
        return
    print(f"  {'Timestamp':<22} {'Location':<30} {'Direction':<12} {'Result'}")
    print(f"  {'─'*22} {'─'*30} {'─'*12} {'─'*10}")
    for e in badge:
        dir_col = GREEN if e["direction"] == "ENTRY" else CYAN
        res_col = GREEN if e["result"] == "GRANTED" else RED
        print(f"  {clean_text(e['timestamp']):<22} {clean_text(e['location']):<30} "
              f"{dir_col}{clean_text(e['direction']):<12}{RESET} {res_col}{clean_text(e['result'])}{RESET}")


def print_printing(printing: list):
    section_header("🖨️   PRINTING ACTIVITY")
    if not printing:
        print(f"  {DIM}No print jobs in the investigation window.{RESET}")
        return
    print(f"  {'Timestamp':<22} {'Printer':<20} {'Document':<35} {'Pages':>6} {'Copies':>7}")
    print(f"  {'─'*22} {'─'*20} {'─'*35} {'─'*6} {'─'*7}")
    for e in printing:
        page_col = RED if e["pages"] * e.get("copies", 1) > 50 else RESET
        print(f"  {clean_text(e['timestamp']):<22} {clean_text(e['printer']):<20} "
              f"{clean_text(e['document_name'])[:34]:<35} "
              f"{page_col}{e['pages']:>6} {e.get('copies',1):>7}{RESET}")


def print_risk_summary(report: dict, source_status: dict):
    section_header("⚠️   RISK ASSESSMENT SUMMARY")
    score = report["risk_score"]
    level = report["risk_level"]
    bar_len = min(int(score / 2), 50)
    bar_col = RED if level in ("CRITICAL","HIGH") else (YELLOW if level == "MEDIUM" else GREEN)
    bar = "█" * bar_len + "░" * (50 - bar_len)

    print(f"\n  Overall Risk Score : {bar_col}{BOLD}{score}/100{RESET}  {clean_text(level)}")
    print(f"  {bar_col}{bar}{RESET}\n")

    failed = [clean_text(s["name"]) for s in source_status.values() if s["status"] == "failed"]
    if failed:
        print(f"  {RED}{BOLD}⚠ WARNING:{RESET} {RED}{len(failed)} data source(s) failed "
              f"({', '.join(failed)}) — the risk score may be understated.{RESET}\n")
    incomplete = [clean_text(s["name"]) for s in source_status.values()
                  if s.get("truncated") or s.get("dropped_records")]
    if incomplete:
        print(f"  {RED}{BOLD}⚠ WARNING:{RESET} {RED}{len(incomplete)} source(s) returned "
              f"incomplete data ({', '.join(incomplete)}: truncated and/or malformed "
              f"records dropped) — the risk score may be understated.{RESET}\n")

    if report["indicators"]:
        print(f"  {BOLD}Triggered Indicators:{RESET}")
        for ind in report["indicators"]:
            sev_col = RED if ind["severity"] == "HIGH" else YELLOW
            print(f"    {sev_col}▶{RESET}  [{sev_col}{clean_text(ind['severity'])}{RESET}]  "
                  f"{clean_text(ind['description'])}")
    else:
        print(f"  {GREEN}No suspicious indicators detected.{RESET}")


def run_triage(
    username:   str,
    mock:       bool,
    output_dir: str,
    dump_json:  bool = False,
    hours:      int = 24,
    config:     RiskConfig | None = None,
    allow_mock_fallback: bool = False,
) -> dict:
    config = config or RiskConfig()
    banner()
    now   = datetime.now().astimezone()
    since = now - timedelta(hours=hours)
    print(f"  {WHITE}Target User  :{RESET} {BOLD}{clean_text(username)}{RESET}")
    print(f"  {WHITE}Time Window  :{RESET} {since.strftime('%Y-%m-%d %H:%M')}  →  {now.strftime('%Y-%m-%d %H:%M')}  ({hours}h)")
    if mock:
        mode = "Simulated (--mock)"
    elif allow_mock_fallback:
        mode = "Live API (mock fallback allowed for unconfigured sources)"
    else:
        mode = "Live API (unconfigured sources fail closed)"
    print(f"  {WHITE}Data Mode    :{RESET} {mode}")

    print(f"\n{DIM}  Querying data sources…{RESET}")
    connectors = {
        "ad":      ADConnector(mock=mock, allow_mock_fallback=allow_mock_fallback),
        "proxy":   ProxyConnector(mock=mock, allow_mock_fallback=allow_mock_fallback),
        "badge":   BadgeConnector(mock=mock, allow_mock_fallback=allow_mock_fallback),
        "printer": PrinterConnector(mock=mock, allow_mock_fallback=allow_mock_fallback),
    }
    # Connectors are network-bound and independent — fetch them in parallel.
    with ThreadPoolExecutor(max_workers=len(connectors)) as pool:
        futures = {key: pool.submit(conn.fetch, username, since, now)
                   for key, conn in connectors.items()}
        data = {key: future.result() for key, future in futures.items()}

    source_status = {
        key: {
            "name":   conn.NAME,
            "status": conn.status,
            "events": len(data[key]),
            "error":  conn.error,
            "dropped_records": conn.dropped_records,
            "truncated": conn.truncated,
        }
        for key, conn in connectors.items()
    }
    print_source_status(source_status)

    ad_data, proxy_data  = data["ad"],    data["proxy"]
    badge_data, printer_data = data["badge"], data["printer"]

    engine      = RiskEngine(config=config)
    risk_report = engine.score(username, ad_data, proxy_data, badge_data, printer_data)

    print_logins(ad_data)
    print_proxy(proxy_data)
    print_badge(badge_data)
    print_printing(printer_data)
    print_risk_summary(risk_report, source_status)

    os.makedirs(output_dir, exist_ok=True)
    ts       = datetime.now().strftime("%Y%m%d_%H%M%S")
    pdf_path = os.path.join(output_dir, f"gumshoe_{safe_filename_part(username)}_{ts}.pdf")

    generate_pdf_report(
        username      = username,
        since         = since,
        ad_data       = ad_data,
        proxy_data    = proxy_data,
        badge_data    = badge_data,
        printer_data  = printer_data,
        risk_report   = risk_report,
        output_path   = pdf_path,
        source_status = source_status,
        config        = config,
    )

    if dump_json:
        json_path = pdf_path.replace(".pdf", ".json")
        payload = {
            "username":      username,
            "generated":     datetime.now().astimezone().isoformat(),
            "window_hours":  hours,
            "window_start":  since.isoformat(),
            "window_end":    now.isoformat(),
            "sources":       source_status,
            "data_complete": all(
                s["status"] != "failed" and not s["truncated"]
                and not s["dropped_records"]
                for s in source_status.values()),
            "risk_score":    risk_report["risk_score"],
            "risk_level":    risk_report["risk_level"],
            "indicators":    risk_report["indicators"],
            "ad_events":     ad_data,
            "proxy_events":  proxy_data,
            "badge_events":  badge_data,
            "print_jobs":    printer_data,
        }
        with open(json_path, "w") as f:
            json.dump(payload, f, indent=2)
        print(f"  JSON dump saved  → {BOLD}{CYAN}{json_path}{RESET}")

    section_header("📄  OUTPUT")
    print(f"  PDF report saved → {BOLD}{CYAN}{pdf_path}{RESET}\n")
    return risk_report


def fail_on_triggered(risk_level: str, fail_on: str | None) -> bool:
    """True when --fail-on is set and the risk level meets the threshold."""
    if fail_on == "critical":
        return risk_level == "CRITICAL"
    if fail_on == "high":
        return risk_level in ("HIGH", "CRITICAL")
    return False


def main():
    parser = argparse.ArgumentParser(
        prog="gumshoe",
        description="GumShoe Report — automated insider threat triage for a target user",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  gumshoe jsmith --mock               # Run against simulated data
  gumshoe jdoe --output ./cases       # Save report to custom directory
  gumshoe jdoe --mock --json          # Also export raw JSON
  gumshoe jdoe --hours 72             # Look back 72 hours instead of 24
  gumshoe jdoe --config myorg.toml    # Custom thresholds/keywords
  gumshoe jdoe --fail-on high         # Exit code 3 if risk is HIGH/CRITICAL
  gumshoe jdoe --mock --no-color      # Plain text output (for logging)

Exit codes:
  0  triage completed
  1  runtime error (API/PDF/filesystem)
  2  usage or configuration error
  3  --fail-on threshold reached
  130  interrupted

Environment variables for live API mode (unconfigured sources fail
closed unless --allow-mock-fallback is passed):
  AD_API_BASE, AD_API_KEY
  PROXY_API_BASE, PROXY_API_KEY
  BADGE_API_BASE, BADGE_API_KEY
  PRINT_API_BASE, PRINT_API_KEY
        """,
    )
    parser.add_argument("username",    help="AD username to investigate (e.g. jsmith)")
    parser.add_argument("--mock",      action="store_true",
                        help="Use simulated data instead of live APIs")
    parser.add_argument("--output",    default="./output",
                        help="Directory for output files (default: ./output)")
    parser.add_argument("--json",      action="store_true",
                        help="Also export raw collected data as a JSON file")
    parser.add_argument("--hours",     type=int, default=24, metavar="N",
                        help="Investigation window in hours (default: 24)")
    parser.add_argument("--config",    metavar="FILE",
                        help="TOML file overriding risk thresholds and keyword lists")
    parser.add_argument("--fail-on",   choices=["high", "critical"],
                        help="Exit with code 3 if the risk level reaches this threshold "
                             "(for scripted pipelines)")
    parser.add_argument("--no-color",  action="store_true",
                        help="Disable ANSI colour output (useful for log redirection)")
    parser.add_argument("--allow-mock-fallback", action="store_true",
                        help="In live mode, substitute simulated data for "
                             "unconfigured sources instead of failing them "
                             "(default: fail closed)")

    args = parser.parse_args()

    if not args.username.strip():
        parser.error("username must not be empty")
    if args.hours <= 0:
        parser.error("--hours must be a positive integer")

    # Honour explicit flag, the NO_COLOR convention, and non-TTY output (pipes).
    if args.no_color or os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        disable_colors()

    config = None
    if args.config:
        try:
            config = load_config(args.config)
        except ConfigError as exc:
            print(f"{RED}Config error: {clean_text(exc)}{RESET}", file=sys.stderr)
            sys.exit(2)

    try:
        risk_report = run_triage(
            username   = args.username,
            mock       = args.mock,
            output_dir = args.output,
            dump_json  = args.json,
            hours      = args.hours,
            config     = config,
            allow_mock_fallback = args.allow_mock_fallback,
        )
    except KeyboardInterrupt:
        print(f"\n{YELLOW}  Triage interrupted by user.{RESET}\n")
        sys.exit(130)
    except OSError as exc:
        print(f"{RED}File error: {clean_text(exc)}{RESET}", file=sys.stderr)
        sys.exit(1)
    except Exception as exc:  # keep analysts out of raw tracebacks
        print(f"{RED}Unexpected error: {exc.__class__.__name__}: {clean_text(exc)}{RESET}", file=sys.stderr)
        sys.exit(1)

    if fail_on_triggered(risk_report["risk_level"], args.fail_on):
        print(f"  {RED}{BOLD}--fail-on {args.fail_on}: risk level "
              f"{risk_report['risk_level']} reached threshold.{RESET}\n")
        sys.exit(3)


if __name__ == "__main__":
    main()
