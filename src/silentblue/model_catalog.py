"""Model catalog: limits, list prices, and tier for each known model.

The packaged catalog ships with Silent Blue. An operator file at
``~/.silentblue/models.toml`` (or ``SILENTBLUE_MODELS_FILE``) adds models or
replaces fields of packaged ones. No network call.
"""

from __future__ import annotations

import os
import threading
import tomllib
from dataclasses import dataclass, field, fields
from importlib import resources
from pathlib import Path

from silentblue.errors import UsageError

_PROVIDERS = frozenset({"openai", "anthropic", "grok", "gemini"})
_TIERS = frozenset({"default", "opt-in"})
_DAYBREAK = frozenset({"blue", "none"})
_DEFAULT_TYPICAL_OUTPUT = 600


@dataclass(frozen=True)
class ModelEntry:
    """One catalog row. Prices are USD per one million tokens."""

    model_id: str
    provider: str
    tier: str
    input: float
    output: float
    cached_input: float | None = None
    cache_write: float | None = None
    long_threshold: int | None = None
    long_input: float | None = None
    long_output: float | None = None
    long_cached_input: float | None = None
    context: int | None = None
    max_output: int | None = None
    efforts: tuple[str, ...] = field(default_factory=tuple)
    default_effort: str = ""
    typical_output: int = _DEFAULT_TYPICAL_OUTPUT
    daybreak: str = "none"
    source: str = ""
    checked: str = ""
    origin: str = "packaged"


_FLOATS = ("input", "output", "cached_input", "cache_write", "long_input", "long_output", "long_cached_input")
_INTS = ("long_threshold", "context", "max_output", "typical_output")
_STRINGS = ("provider", "tier", "default_effort", "daybreak", "source", "checked")
_KNOWN = frozenset(item.name for item in fields(ModelEntry)) - {"model_id", "origin"}

_cache_lock = threading.Lock()
_cache: tuple[tuple[str, float], dict[str, ModelEntry]] | None = None


def override_path() -> Path:
    """Operator catalog file. It need not exist."""

    raw = os.environ.get("SILENTBLUE_MODELS_FILE", "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".silentblue" / "models.toml"


def load_catalog() -> dict[str, ModelEntry]:
    """Packaged entries merged with the operator file, keyed by model id."""

    global _cache
    path = override_path()
    try:
        stamp = path.stat().st_mtime
    except OSError:
        stamp = -1.0
    key = (str(path), stamp)
    with _cache_lock:
        if _cache is not None and _cache[0] == key:
            return _cache[1]
    entries = _parse(_packaged_text(), "packaged", {})
    if stamp >= 0:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise UsageError(f"cannot read model catalog {path}") from exc
        entries = _parse(text, str(path), entries)
    with _cache_lock:
        _cache = (key, entries)
    return entries


def lookup(provider: str, model: str) -> ModelEntry | None:
    """Catalog row for a provider and model id, or None when unknown."""

    entry = load_catalog().get(model.strip())
    if entry is None or entry.provider != provider:
        return None
    return entry


def catalog_date() -> str:
    """Date the packaged catalog prices were last read."""

    data = tomllib.loads(_packaged_text())
    return str(data.get("catalog", {}).get("checked", ""))


def _packaged_text() -> str:
    return resources.files("silentblue").joinpath("data/models.toml").read_text(encoding="utf-8")


def _parse(text: str, origin: str, base: dict[str, ModelEntry]) -> dict[str, ModelEntry]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise UsageError(f"model catalog {origin} is not valid TOML: {exc}") from exc
    models = data.get("models", {})
    if not isinstance(models, dict):
        raise UsageError(f"model catalog {origin}: [models] must be a table")
    merged = dict(base)
    for model_id, raw in models.items():
        if not isinstance(raw, dict):
            raise UsageError(f"model catalog {origin}: {model_id} must be a table")
        merged[model_id] = _entry(model_id, raw, origin, merged.get(model_id))
    return merged


def _entry(model_id: str, raw: dict, origin: str, previous: ModelEntry | None) -> ModelEntry:
    where = f"model catalog {origin}: {model_id}"
    unknown = sorted(set(raw) - _KNOWN)
    if unknown:
        raise UsageError(f"{where} has unknown field {unknown[0]}")
    values: dict[str, object] = {}
    if previous is not None:
        values = {item.name: getattr(previous, item.name) for item in fields(ModelEntry)}
    values["model_id"] = model_id
    values["origin"] = origin
    for name in _FLOATS:
        if name in raw:
            value = raw[name]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
                raise UsageError(f"{where}: {name} must be a number zero or above")
            values[name] = float(value)
    for name in _INTS:
        if name in raw:
            value = raw[name]
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise UsageError(f"{where}: {name} must be a whole number above zero")
            values[name] = value
    for name in _STRINGS:
        if name in raw:
            if not isinstance(raw[name], str):
                raise UsageError(f"{where}: {name} must be text")
            values[name] = raw[name].strip()
    if "efforts" in raw:
        efforts = raw["efforts"]
        if not isinstance(efforts, list) or not all(isinstance(item, str) for item in efforts):
            raise UsageError(f"{where}: efforts must be a list of text")
        values["efforts"] = tuple(efforts)
    values.setdefault("tier", "opt-in")
    for name in ("provider", "input", "output"):
        if name not in values:
            raise UsageError(f"{where} needs {name}")
    if values["provider"] not in _PROVIDERS:
        raise UsageError(f"{where}: provider must be openai, anthropic, grok, or gemini")
    if values["tier"] not in _TIERS:
        raise UsageError(f"{where}: tier must be default or opt-in")
    if values.get("daybreak", "none") not in _DAYBREAK:
        raise UsageError(f"{where}: daybreak must be blue or none")
    if values.get("long_threshold") is not None and (
        values.get("long_input") is None or values.get("long_output") is None
    ):
        raise UsageError(f"{where}: long_threshold needs long_input and long_output")
    effort = values.get("default_effort") or ""
    if effort and effort not in values.get("efforts", ()):
        raise UsageError(f"{where}: default_effort must be one of efforts")
    return ModelEntry(**values)
