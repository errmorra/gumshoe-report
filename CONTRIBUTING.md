# Contributing to GumShoe Report

Thanks for your interest in contributing! Here's how to get started.

## Development Setup

```bash
git clone https://github.com/errmorra/gumshoe-report.git
cd gumshoe-report
```

### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m pip install -e .
```

### Windows (PowerShell)

```powershell
py -3 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m pip install -e .
```

### Windows (cmd.exe)

```bat
py -3 -m venv .venv
.venv\Scripts\activate.bat
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m pip install -e .
```

## Running Tests

```bash
python -m pytest tests/ -v
```

## Adding a Risk Rule

1. Open `engine/risk_engine.py`
2. Add your rule inside `RiskEngine.score()` — increment `total` and append to `indicators`
3. If the rule needs a tunable threshold or keyword list, add it to `RiskConfig` in `engine/config.py` and document it in `gumshoe.example.toml`
4. Add a corresponding test in `tests/test_risk_engine.py`
5. Update the scoring table in `README.md`

## Adding a Connector

1. Create `connectors/your_connector.py`, subclassing `connectors.base.BaseConnector`
2. Set `NAME`, `ENV_BASE`, and `ENV_KEY` class attributes, and implement `_live_fetch()` (calls your API and raises on failure) and `_mock_data()` (returns synthetic data) — fallback, status tracking, and error handling come from the base class
3. Normalise timestamps with `self._clean_timestamp()` inside `_normalise()`
4. Wire it into `gumshoe.py` and add tests in `tests/test_connectors.py`
5. Document required env vars in `README.md`

## Pull Request Checklist

- [ ] Tests pass locally (`pytest tests/ -v`)
- [ ] Mock mode still works end-to-end (`python gumshoe.py testuser --mock`)
- [ ] No API keys or real usernames committed
- [ ] CHANGELOG.md updated under `[Unreleased]`
