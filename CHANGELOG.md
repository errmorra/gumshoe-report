# Changelog

All notable changes to GumShoe Report will be documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [1.1.0] — 2026-06-12

### Added
- `--hours N` flag for a configurable investigation window (default remains 24)
- `--config FILE` flag: TOML file overriding all risk thresholds and keyword lists (see `gumshoe.example.toml`); shared `RiskConfig` removes keyword duplication between the engine and PDF report
- `--fail-on high|critical` flag: exit code 3 when the risk level reaches the threshold, for scripted pipelines; documented exit codes for all error cases
- Automatic mock-data fallback when a connector's API env vars are unset (as documented in the README), clearly flagged as `mock-fallback`
- Per-source data status (live / simulated / fallback / failed) shown in the terminal, in a new *Data Source Status* PDF table, and in the JSON `sources` field, with prominent warnings when a source fails
- Two cross-source correlation rules: successful login with no granted badge entry (+15) and large upload combined with sensitive printing/exfil browsing (+10)
- Shared `BaseConnector` with status tracking, env-var resolution at runtime, and ISO 8601 timestamp normalisation
- Connectors now fetch concurrently, cutting live-mode latency roughly 4×
- Test suites for connectors, config loading, and the CLI (including an end-to-end mock smoke test); GitHub Actions CI on Python 3.10–3.12
- Root `.gitignore`, `requirements-dev.txt`, and package `__init__.py` files

### Fixed
- External-IP detection now uses `ipaddress.is_private` (RFC 1918) instead of naive prefix matching that misclassified public `172.*`/`192.*` addresses as internal
- Restricted-location badge rule no longer penalises granted access; it only fires on denied swipes
- Timestamps in ISO 8601 format (e.g. from live APIs) are parsed correctly by the after-hours rules instead of being silently ignored
- Usernames are sanitised before use in output filenames (path-traversal protection)
- `--no-color` no longer relies on a fragile self-import; colors also auto-disable for non-TTY output and honour `NO_COLOR`
- Unhandled exceptions (PDF write failures, permission errors) now produce clean error messages and exit codes instead of tracebacks
- `pip install -e .` console script works: added `py_modules`/package init files to `setup.py`
- JSON export now records the investigation window and data completeness

### Changed
- Default output directory moved from `./reports` (which collided with the `reports/` Python package) to `./output`
- Removed orphaned `gumshoe-report/gumshoe/` directory and `setup.py` placeholder metadata

---

## [1.0.0] — 2026-04-26

### Added
- Initial release of GumShoe Report
- Active Directory / SIEM connector (`ADConnector`) with live API + mock mode
- Web proxy / CASB connector (`ProxyConnector`) with category-based flagging
- Physical access / badge connector (`BadgeConnector`) with restricted-area detection
- Print management connector (`PrinterConnector`) with sensitive-filename keyword matching
- Rule-based risk engine (`RiskEngine`) with 13 weighted indicators across 4 categories
- ReportLab PDF report with cover page, risk summary, event tables, and analyst notes
- JSON export (`--json`) for SIEM ingestion
- `--mock` flag for demo/training/CI use without live APIs
- `--no-color` flag for plain-text log redirection
- `pip install -e .` support via `setup.py` with `gumshoe` console script entry point
- MIT license
