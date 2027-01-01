# Changelog

All notable changes to GumShoe Report will be documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [Unreleased]

### Added
- `--allow-mock-fallback` flag: opt in to substituting simulated data for unconfigured connectors in live mode
- Per-source `dropped_records` and `truncated` flags in terminal output, the PDF *Data Source Status* table, and the JSON `sources` field, with incomplete-data warnings; `data_complete` now also accounts for them
- Badge and printer connectors send a result `limit` (1000), matching AD (500) and proxy (1000)

### Changed
- **Mock fallback is now fail-closed by default**: in live mode an unconfigured connector reports FAILED with no data instead of substituting scored synthetic events (use `--allow-mock-fallback` for the previous behaviour)
- Mock data is generated inside the requested investigation window at any `--hours` value, with a per-connector `random.Random` seeded via hashlib — deterministic across runs/processes, no global RNG state
- External-IP detection uses an explicit internal-range allowlist (RFC 1918, loopback, link-local, CGNAT, IPv6 ULA/link-local/loopback); documentation/reserved/unspecified/missing/unparseable addresses are no longer trusted as internal, and the indicator wording says "outside internal ranges (external or unverifiable)"

### Fixed
- PDF report escapes every interpolated log-derived value (username, domains, document names, locations, indicator text, error strings) — markup payloads no longer crash generation or inject formatting; terminal output strips ANSI/control characters from log-derived fields
- Config validation rejects bare strings for list settings, booleans in integer settings, and `after_hours_start <= after_hours_end`
- Connector normalisation is case-insensitive for result/direction/access enums, interprets `mfa_method` false/0/"false"/"none"/null as no MFA, and drops-and-counts individual malformed records instead of failing the whole source
- Timezone-aware vendor timestamps are converted to local time (offsets are no longer dropped), after-hours rules use the local hour, and the window start is sent to APIs with its timezone offset
- Live events are filtered client-side to the investigation window, and a full page of API results flags possible truncation instead of silently understating the score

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
