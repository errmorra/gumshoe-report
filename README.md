# 🔍 GumShoe Report

**Automated Insider Threat Triage — 24-Hour User Activity Aggregator**

GumShoe Report is a Python CLI tool built for security analysts. Given a username, it instantly pulls and correlates a configurable window (default 24 hours) of activity across four data sources, scores the user's behavior with a rule-based risk engine, and produces a color-coded terminal summary alongside a formatted PDF investigation report.

---

## Features

- **Multi-source correlation** — Active Directory logins, web proxy history, badge swipes, and print jobs in a single command, including cross-source rules (e.g. logins with no badge presence)
- **Risk scoring engine** — 15 configurable rules covering authentication, data transfer, physical access, printing anomalies, and cross-source correlation
- **Tunable thresholds** — Business hours, upload/print thresholds, and keyword lists overridable via a TOML config file (`--config`)
- **Color-coded terminal output** — Suspicious entries highlighted at a glance; colors auto-disable when piping output
- **PDF investigation report** — ReportLab-generated case file with cover page, risk summary, indicator table, data source status, and analyst notes section
- **JSON export** — Raw collected data exportable for SIEM ingestion or further analysis
- **Mock mode** — Realistic synthetic dataset for demos, training, and CI testing without live API access
- **Live API ready** — Connector stubs for AD/SIEM, CASB/proxy, badge access control, and PaperCut/print management, with automatic mock fallback when env vars are unset
- **Data completeness tracking** — Failed data sources are reported prominently in the terminal, PDF, and JSON instead of silently lowering the score
- **Pipeline friendly** — `--fail-on high|critical` exit code for scripted triage workflows

---

## Quickstart

```bash
# 1. Clone the repo
git clone https://github.com/errmorra/gumshoe-report.git
cd gumshoe-report

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run against simulated data
python gumshoe.py jsmith --mock

# 4. Save report to a custom directory and also export JSON
python gumshoe.py jsmith --mock --output ./cases --json
```

---

## Installation

Python 3.10+ is required.

### 1) Create and activate a virtual environment

#### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
```

#### Windows (PowerShell)

```powershell
py -3 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
```

#### Windows (cmd.exe)

```bat
py -3 -m venv .venv
.venv\Scripts\activate.bat
python -m pip install --upgrade pip
```

### 2) Install project dependencies

```bash
python -m pip install -r requirements.txt
```

### 3) (Optional) Install as a CLI command in your environment

```bash
python -m pip install -e .
gumshoe jsmith --mock
```

---

## Usage

```
usage: gumshoe [-h] [--mock] [--output OUTPUT] [--json] [--hours N]
               [--config FILE] [--fail-on {high,critical}] [--no-color]
               username

positional arguments:
  username         AD username to investigate (e.g. jsmith)

options:
  --mock           Use simulated data instead of live APIs
  --output OUTPUT  Directory for output files (default: ./output)
  --json           Also export raw collected data as a JSON file
  --hours N        Investigation window in hours (default: 24)
  --config FILE    TOML file overriding risk thresholds and keyword lists
  --fail-on {high,critical}
                   Exit with code 3 if the risk level reaches this threshold
  --no-color       Disable ANSI colour output (useful for log redirection)
```

### Examples

```bash
# Demo with built-in simulated data
python gumshoe.py jsmith --mock

# Investigate a real user (requires API env vars — see below)
python gumshoe.py jdoe

# Look back 72 hours instead of 24
python gumshoe.py jdoe --hours 72

# Save to a specific case folder and export JSON
python gumshoe.py jdoe --mock --output ./cases/2024-10-jdoe --json

# Use organisation-specific thresholds and keywords
python gumshoe.py jdoe --config myorg.toml

# Scripted pipeline: non-zero exit if the user scores HIGH or CRITICAL
python gumshoe.py jdoe --fail-on high && echo "clean"

# Plain text output (for piping to a log file)
python gumshoe.py jdoe --mock --no-color > jdoe_triage.txt
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Triage completed |
| 1 | Runtime error (API/PDF/filesystem) |
| 2 | Usage or configuration error |
| 3 | `--fail-on` threshold reached |
| 130 | Interrupted (Ctrl-C) |

---

## Connecting Live APIs

Set environment variables before running. Each connector independently falls back to mock data when its variables are missing — the fallback is clearly flagged in the terminal output, the PDF's *Data Source Status* table, and the JSON `sources` field.

| Variable | Description |
|---|---|
| `AD_API_BASE` | Base URL for your SIEM / AD event log API |
| `AD_API_KEY` | API key or bearer token for AD/SIEM |
| `PROXY_API_BASE` | Base URL for your web proxy / CASB API |
| `PROXY_API_KEY` | API key for proxy/CASB |
| `BADGE_API_BASE` | Base URL for your physical access control API |
| `BADGE_API_KEY` | API key for badge/access system |
| `PRINT_API_BASE` | Base URL for PaperCut / PrintAudit / CUPS API |
| `PRINT_API_KEY` | API key for print management server |

```bash
export AD_API_BASE=https://siem.yourorg.com/api/v1
export AD_API_KEY=your-token
python gumshoe.py jdoe
```

If a configured API call fails at runtime, the source is reported as **FAILED** and a prominent warning notes that the risk score may be understated — partial data never silently produces a clean-looking report.

Each connector's `_live_fetch()` method documents the expected API response schema. Adapt field mapping in `_normalise()` to match your vendor's output. Vendor timestamps in ISO 8601 (including `T` separators and `Z` suffixes) are normalised automatically.

---

## Configuration File

All scoring thresholds and keyword lists can be overridden with a TOML file — see [`gumshoe.example.toml`](gumshoe.example.toml) for every available key and its default:

```toml
after_hours_start      = 18          # business day ends at 6 pm
upload_threshold_bytes = 100000000   # 100 MB
sensitive_keywords     = ["confidential", "blueprint", "merger"]
```

```bash
python gumshoe.py jdoe --config myorg.toml
```

Unknown keys are rejected so typos don't silently fall back to defaults.

---

## Project Structure

```
gumshoe-report/
├── gumshoe.py                   # CLI entry point
├── connectors/
│   ├── base.py                  # Shared fetch/fallback/status logic
│   ├── ad_connector.py          # Active Directory / SIEM logins
│   ├── proxy_connector.py       # Web proxy / CASB browsing history
│   ├── badge_connector.py       # Physical access control system
│   └── printer_connector.py     # Print management server
├── engine/
│   ├── config.py                # RiskConfig defaults + TOML loading
│   └── risk_engine.py           # Rule-based risk scoring (0–100)
├── reports/
│   └── pdf_report.py            # ReportLab PDF generator
├── tests/
│   ├── test_risk_engine.py      # Unit tests for scoring rules
│   ├── test_connectors.py       # Connector mock/fallback/live tests
│   ├── test_config.py           # TOML config loading tests
│   └── test_cli.py              # CLI + end-to-end mock tests
├── gumshoe.example.toml         # Annotated example config file
├── requirements.txt
├── requirements-dev.txt
├── setup.py
├── .gitignore
└── README.md
```

---

## Risk Scoring Rules

Scores are additive and capped at 100. Risk levels: **LOW** (0–24) · **MEDIUM** (25–49) · **HIGH** (50–74) · **CRITICAL** (75+)

All thresholds and keyword lists below are the defaults and can be tuned with `--config` (see [Configuration File](#configuration-file)). External IPs are detected per RFC 1918 (`ipaddress.is_private`).

| Category | Rule | Points |
|---|---|---|
| Authentication | Successful login without MFA | +15 |
| Authentication | Login from external/public IP | +20 |
| Authentication | 3+ failed login attempts | +20 |
| Authentication | 1–2 failed login attempts | +8 |
| Temporal | Login outside business hours | +10 |
| Web Activity | Visited exfil-category site (Mega, Tor, etc.) | +15 |
| Data Transfer | Outbound upload >50 MB via proxy | +25 |
| Physical Access | Denied badge swipe | +15 |
| Physical Access | Denied swipe at classified/restricted location | +5 |
| Physical Access | Badge event outside business hours | +10 |
| Printing | Sensitive keyword in document name | +20 |
| Printing | Total pages printed >200 | +15 |
| Temporal | Print job submitted outside business hours | +10 |
| Correlation | Successful login(s) with no granted badge entry | +15 |
| Correlation | Large upload + sensitive printing/exfil browsing | +10 |

---

## Output

### Terminal
Color-coded tables for each data source, followed by a risk score bar and triggered indicator list.

### PDF Report (`gumshoe_<username>_<timestamp>.pdf`)
- **Cover page** — subject, investigation window, classification label
- **Executive summary** — risk score, risk level, full indicator table
- **Data source status** — per-source live/simulated/failed status, with a warning when data is incomplete
- **AD login events** — workstation, IP, result, MFA status
- **Web proxy history** — domain, category, bytes transferred (flagged above the upload threshold)
- **Badge swipes** — location, direction, access result (restricted areas highlighted)
- **Print jobs** — document name, printer, page count (sensitive filenames flagged)
- **Analyst notes** — blank lined section for investigator comments

### JSON (`gumshoe_<username>_<timestamp>.json`)
Full structured dump including all raw events, per-source status, the investigation window, and the risk report — suitable for SIEM ingestion.

---

## Running Tests

```bash
python -m pip install -r requirements-dev.txt
python -m pytest tests/ -v
```

Tests also run in CI on Python 3.10–3.12 (see `.github/workflows/ci.yml`).

---

## Contributing

1. Fork the repo
2. Create a feature branch: `git checkout -b feature/new-rule`
3. Add your rule in `engine/risk_engine.py` and a test in `tests/`
4. Open a pull request

---

## License

MIT — see [LICENSE](LICENSE) for details.

---

> **Disclaimer:** GumShoe Report is a security operations tool intended for authorized use only. Always ensure investigations comply with your organization's policies, applicable law, and employee privacy regulations.
