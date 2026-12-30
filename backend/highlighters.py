"""Syntax highlighter presets and persistent JSON rule store for klogg-next."""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "highlighters.json"

DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "id": "rule-err",
        "name": "Error Severity",
        "pattern": r"\b(ERROR|FATAL|CRITICAL|EXCEPTION|TRACEBACK|FAILED|CLEAR|TAMPER)\b",
        "case_sensitive": False,
        "enabled": True,
        "color": "#B91C1C",
        "background": "rgba(220,38,38,0.12)",
        "bold": True,
        "whole_line": False,
    },
    {
        "id": "rule-warn",
        "name": "Warning Severity",
        "pattern": r"\b(WARN|WARNING|DEPRECATED|DENIED|UNAUTHORIZED)\b",
        "case_sensitive": False,
        "enabled": True,
        "color": "#52525B",
        "background": "rgba(82,82,91,0.12)",
        "bold": True,
        "whole_line": False,
    },
    {
        "id": "rule-info",
        "name": "Info Severity",
        "pattern": r"\b(INFO|NOTICE|ACCEPTED)\b",
        "case_sensitive": False,
        "enabled": True,
        "color": "#1D4ED8",
        "background": "",
        "bold": False,
        "whole_line": False,
    },
    {
        "id": "rule-debug",
        "name": "Debug / Trace",
        "pattern": r"\b(DEBUG|TRACE)\b",
        "case_sensitive": False,
        "enabled": True,
        "color": "#786658",
        "background": "",
        "bold": False,
        "whole_line": False,
    },
    {
        "id": "rule-timestamp",
        "name": "ISO Timestamps",
        "pattern": r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b",
        "case_sensitive": False,
        "enabled": True,
        "color": "#3F3F46",
        "background": "",
        "bold": False,
        "whole_line": False,
    },
    {
        "id": "rule-ip",
        "name": "IPv4 Addresses",
        "pattern": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        "case_sensitive": False,
        "enabled": True,
        "color": "#166534",
        "background": "rgba(22,163,74,0.08)",
        "bold": True,
        "whole_line": False,
    },
    {
        "id": "rule-http-5xx",
        "name": "HTTP 5xx Status",
        "pattern": r"(?:status[=:]\s*|\s)5\d{2}\b",
        "case_sensitive": False,
        "enabled": True,
        "color": "#991B1B",
        "background": "",
        "bold": True,
        "whole_line": False,
    },
    {
        "id": "rule-http-4xx",
        "name": "HTTP 4xx Status",
        "pattern": r"(?:status[=:]\s*|\s)4\d{2}\b",
        "case_sensitive": False,
        "enabled": True,
        "color": "#52525B",
        "background": "",
        "bold": False,
        "whole_line": False,
    },
    {
        "id": "rule-http-2xx",
        "name": "HTTP 2xx Status",
        "pattern": r"(?:status[=:]\s*|\s)2\d{2}\b",
        "case_sensitive": False,
        "enabled": True,
        "color": "#15803D",
        "background": "",
        "bold": False,
        "whole_line": False,
    },
    {
        "id": "rule-json-key",
        "name": "JSON Keys",
        "pattern": r'"[A-Za-z_][A-Za-z0-9_-]*"(?=\s*:)',
        "case_sensitive": False,
        "enabled": True,
        "color": "#71717A",
        "background": "",
        "bold": False,
        "whole_line": False,
    },
]


def _validate_rule(raw: dict[str, Any], index: int) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError(f"Rule #{index + 1} must be an object.")
    pattern = str(raw.get("pattern", ""))
    if not pattern:
        raise ValueError(f"Rule #{index + 1} ('{raw.get('name', '')}') has an empty pattern.")
    case_sensitive = bool(raw.get("case_sensitive", False))
    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        re.compile(pattern, flags)
    except re.error as exc:
        raise ValueError(f"Rule #{index + 1} has invalid regex '{pattern}': {exc}") from exc

    return {
        "id": str(raw.get("id") or f"rule-{index + 1}"),
        "name": str(raw.get("name") or f"Rule {index + 1}"),
        "pattern": pattern,
        "case_sensitive": case_sensitive,
        "enabled": bool(raw.get("enabled", True)),
        "color": str(raw.get("color") or ""),
        "background": str(raw.get("background") or ""),
        "bold": bool(raw.get("bold", False)),
        "whole_line": bool(raw.get("whole_line", False)),
    }


class HighlighterStore:
    """Thread-safe persistent store for regex syntax highlighter rules."""

    def __init__(self, config_path: Path | None = None) -> None:
        self._path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
        self._lock = threading.RLock()
        self._rules: list[dict[str, Any]] = self._load()

    def _load(self) -> list[dict[str, Any]]:
        if not self._path.exists():
            return [dict(r) for r in DEFAULT_RULES]
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            if isinstance(data, list) and data:
                return [_validate_rule(r, i) for i, r in enumerate(data)]
        except Exception:
            pass
        return [dict(r) for r in DEFAULT_RULES]

    def get_rules(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._rules]

    def set_rules(self, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not isinstance(rules, list):
            raise ValueError("Rules must be provided as a list.")
        validated = [_validate_rule(r, i) for i, r in enumerate(rules)]
        with self._lock:
            self._rules = validated
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._path.write_text(json.dumps(validated, indent=2), encoding="utf-8")
            return [dict(r) for r in self._rules]
