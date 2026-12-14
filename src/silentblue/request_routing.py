"""Multi-line request-routing gaps (SSRF, path traversal, open redirect).

Same-line cases stay in ``coverage.extra_findings``. This module catches the
common split: assign from the request, then call the sink a few lines later.
"""

from __future__ import annotations

import re

from silentblue.catalog import rule_context
from silentblue.models import Finding
from silentblue.redact import redact

_WINDOW = 40
_REQUEST = re.compile(
    r"(?i)(?:request\.(?:args|form|values|json|data|GET|POST|body|query|params|files|headers)|"
    r"req\.(?:query|body|params|originalUrl|url|headers)|params\[|input\s*\()"
)
_ASSIGN = re.compile(
    r"(?i)^\s*(?:const|let|var)?\s*(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<rhs>.+)$"
)
_HTTP = re.compile(
    r"(?i)(?:requests\.(?:get|post|put|patch|delete|head|request)|"
    r"httpx\.(?:get|post|request)|urllib\.request\.urlopen|\burlopen|"
    r"axios\.(?:get|post|put|request)|\bfetch\s*\(|\bgot(?:\.(?:get|post))?|"
    r"http\.Get|http\.Post|client\.(?:get|post|request))\s*\("
)
_PATH = re.compile(
    r"(?i)(?:send_file|sendFile|os\.path\.join|path\.join|filepath\.Join|path\.resolve)\s*\("
)
_REDIRECT = re.compile(r"(?i)(?:\bredirect\s*\(|\blocation\s*=|res\.redirect\s*\()")
_ROUTE = (
    "Read outbound URLs from configuration. If a redirect must vary, accept only a relative path "
    "that matches an allow-list in code, and reject a scheme, host, or // prefix."
)
_PATH_REPAIR = (
    "Resolve the path under a fixed root with the language's path API. "
    "Reject the result when the resolved path is not still inside that root."
)


def request_routing_findings(path: str, text: str) -> list[Finding]:
    """Return multi-line request→sink gaps for one source file."""

    lines = text.splitlines()
    tainted: dict[str, int] = {}
    hits: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for number, line in enumerate(lines, start=1):
        if _is_comment(line):
            continue
        _expire(tainted, number)
        assign = _ASSIGN.match(line.rstrip(";"))
        if assign is not None and _REQUEST.search(assign.group("rhs")):
            tainted[assign.group("name")] = number
        # Same-line request+sink stays in coverage; skip to avoid duplicates.
        if _REQUEST.search(line):
            continue
        names = _used_names(line)
        if not names:
            continue
        prior = [name for name in names if name in tainted]
        if not prior:
            continue
        rule = _sink_rule(line)
        if rule is None:
            continue
        key = (rule, number)
        if key in seen:
            continue
        seen.add(key)
        origin = min(tainted[name] for name in prior)
        hits.append(_hit(path, number, line, rule, origin, prior[0]))
    return hits


def mention_patterns() -> dict[str, tuple[re.Pattern[str], ...]]:
    return {
        "request-url-from-input": (_HTTP, _REQUEST),
        "path-from-request": (_PATH, _REQUEST),
        "redirect-from-request": (_REDIRECT, _REQUEST),
    }


def _sink_rule(line: str) -> str | None:
    if _HTTP.search(line):
        return "request-url-from-input"
    if _PATH.search(line):
        return "path-from-request"
    if _REDIRECT.search(line):
        return "redirect-from-request"
    return None


def _used_names(line: str) -> list[str]:
    return re.findall(r"\b([A-Za-z_]\w*)\b", line)


def _expire(tainted: dict[str, int], number: int) -> None:
    for name in list(tainted):
        if number - tainted[name] > _WINDOW:
            del tainted[name]


def _is_comment(line: str) -> bool:
    stripped = line.strip()
    return (
        stripped.startswith("#")
        or stripped.startswith("//")
        or stripped.startswith("/*")
        or stripped.startswith("*")
    )


def _hit(path: str, number: int, line: str, rule_id: str, origin: int, name: str) -> Finding:
    if rule_id == "path-from-request":
        family, severity, title, repair, confidence = (
            "request-routing",
            "high",
            "File path taken from the request",
            _PATH_REPAIR,
            0.7,
        )
        detail = f"`{name}` is assigned from request data at line {origin} and later used in a file-path sink."
    elif rule_id == "redirect-from-request":
        family, severity, title, repair, confidence = (
            "request-routing",
            "medium",
            "Redirect target taken from the request",
            _ROUTE,
            0.65,
        )
        detail = f"`{name}` is assigned from request data at line {origin} and later used as a redirect target."
    else:
        family, severity, title, repair, confidence = (
            "request-routing",
            "high",
            "Outbound URL taken from the request",
            _ROUTE,
            0.7,
        )
        detail = f"`{name}` is assigned from request data at line {origin} and later used as an outbound URL."
    snippet = redact(line.strip())
    if len(snippet) > 240:
        snippet = snippet[:240]
    ctx = rule_context(rule_id)
    return Finding(
        rule_id=rule_id,
        control_family=family,
        severity=severity,  # type: ignore[arg-type]
        title=title,
        file=path,
        line=number,
        description=ctx.description if ctx is not None else detail,
        remediation=repair,
        snippet=snippet,
        confidence=confidence,
        verdict="detector",
    )
