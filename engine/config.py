"""
Shared configuration for risk scoring and report highlighting.

Defaults match the documented v1.0 behaviour. Every value can be overridden
with a TOML file passed via ``gumshoe <user> --config myorg.toml``
(see gumshoe.example.toml in the repo root).
"""

from dataclasses import dataclass, fields

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover — Python 3.10
    import tomli as tomllib


class ConfigError(Exception):
    """Raised when a config file is missing, malformed, or invalid."""


DEFAULT_SENSITIVE_KEYWORDS = (
    "confidential", "classified", "employee", "ssn", "database",
    "export", "source", "ip_transfer", "salary", "customer",
)
DEFAULT_EXFIL_CATEGORIES = (
    "Cloud Storage", "File Sharing", "Anonymizer", "Data Exfil",
)
DEFAULT_RESTRICTED_LOCATIONS = (
    "SERVER ROOM", "RESTRICTED", "DATA CENTER", "EXECUTIVE",
)


@dataclass(frozen=True)
class RiskConfig:
    """All tunable thresholds and keyword lists used by the risk engine
    and the PDF report highlighting.

    Business hours wrap midnight: events at/after ``after_hours_start``
    (evening, default 20:00) or before ``after_hours_end`` (morning,
    default 06:00) are after-hours, so after_hours_start must be greater
    than after_hours_end.
    """

    after_hours_start:      int = 20            # 8 pm
    after_hours_end:        int = 6             # 6 am
    upload_threshold_bytes: int = 50_000_000    # 50 MB
    bulk_print_pages:       int = 200
    sensitive_keywords:     tuple = DEFAULT_SENSITIVE_KEYWORDS
    exfil_categories:       tuple = DEFAULT_EXFIL_CATEGORIES
    restricted_locations:   tuple = DEFAULT_RESTRICTED_LOCATIONS

    def __post_init__(self):
        _validate(self)


def load_config(path: str) -> RiskConfig:
    """Load a TOML config file and merge it over the defaults.

    Unknown keys raise ConfigError so typos don't silently fall back to
    default thresholds.
    """
    try:
        with open(path, "rb") as f:
            raw = tomllib.load(f)
    except FileNotFoundError:
        raise ConfigError(f"Config file not found: {path}")
    except OSError as exc:
        raise ConfigError(f"Cannot read config file {path}: {exc}")
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in {path}: {exc}")

    valid_keys = {f.name for f in fields(RiskConfig)}
    overrides = {}
    for key, value in raw.items():
        if key not in valid_keys:
            raise ConfigError(
                f"Unknown config key {key!r} "
                f"(valid keys: {', '.join(sorted(valid_keys))})"
            )
        if isinstance(value, list):
            value = tuple(value)
        overrides[key] = value

    # RiskConfig.__post_init__ validates; surface failures as ConfigError.
    return RiskConfig(**overrides)


def _is_int(value) -> bool:
    # bool is a subclass of int — TOML true/false must not pass as 1/0.
    return isinstance(value, int) and not isinstance(value, bool)


def _validate(config: RiskConfig) -> None:
    for name in ("after_hours_start", "after_hours_end"):
        value = getattr(config, name)
        if not _is_int(value) or not 0 <= value <= 23:
            raise ConfigError(f"{name} must be an integer hour between 0 and 23, got {value!r}")

    if config.after_hours_start <= config.after_hours_end:
        raise ConfigError(
            "after_hours_start must be greater than after_hours_end "
            "(business hours wrap midnight: after-hours is at/after "
            f"after_hours_start or before after_hours_end), got "
            f"start={config.after_hours_start!r}, end={config.after_hours_end!r}")

    for name in ("upload_threshold_bytes", "bulk_print_pages"):
        value = getattr(config, name)
        if not _is_int(value) or value <= 0:
            raise ConfigError(f"{name} must be a positive integer, got {value!r}")

    for name in ("sensitive_keywords", "exfil_categories", "restricted_locations"):
        value = getattr(config, name)
        # A bare string is iterable character-by-character and would match
        # single letters — require an actual list/tuple of strings.
        if isinstance(value, str) or not isinstance(value, (list, tuple)) or \
                not all(isinstance(item, str) and item for item in value):
            raise ConfigError(f"{name} must be a list of non-empty strings, got {value!r}")
