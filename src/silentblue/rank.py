"""Defense-priority ranking and stable case ids."""

from __future__ import annotations

import hashlib

from silentblue.models import CASE_ID, Finding

_SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def case_id_for(file: str, line: int, rule_id: str, *, salt: str = "") -> str:
    """Mint ``sb1_`` plus 32 hex characters from the gap's identity."""

    bucket = (max(line, 1) - 1) // 10
    payload = f"{file}|{bucket}|{rule_id}|{salt}"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]
    return f"sb1_{digest}"


def free_case_id(finding: Finding, taken: set[str]) -> str:
    """The first unused id for this gap. It is added to ``taken``.

    The bucket id comes first, then the exact line, then a counter, so any
    number of gaps on one line each get an id.
    """

    def mint(salt: str) -> str:
        return case_id_for(finding.file, finding.line, finding.rule_id, salt=salt)

    case_id = mint(finding.advisory_id)
    extra = f"{finding.advisory_id}|{finding.line}" if finding.advisory_id else str(finding.line)
    if case_id in taken:
        case_id = mint(extra)
    count = 2
    while case_id in taken:
        case_id = mint(f"{extra}#{count}")
        count += 1
    taken.add(case_id)
    return case_id


def distinct_case_ids(findings: list[Finding]) -> list[Finding]:
    """Keep order and existing ids; give a new id to any later repeat."""

    taken = {f.case_id for f in findings if CASE_ID.fullmatch(f.case_id or "")}
    kept: set[str] = set()
    out: list[Finding] = []
    for finding in findings:
        if finding.case_id in taken and finding.case_id not in kept:
            kept.add(finding.case_id)
            out.append(finding)
        else:
            out.append(finding.model_copy(update={"case_id": free_case_id(finding, taken)}))
    return out


_DISMISSED = frozenset({"false_positive_pattern", "false_positive_scope", "low_risk_hygiene"})


def order_for_report(findings: list[Finding]) -> list[Finding]:
    """Product gaps first, grouped by severity, then the appendix rows. Numbers start at 1."""

    def key(finding: Finding) -> tuple:
        role = finding.role or ""
        dismissed = finding.verification is not None and finding.verification.verdict in _DISMISSED
        if role in {"", "product"} and not dismissed:
            group = 0
        elif role in {"", "product"}:
            group = 1
        else:
            group = 2
        cited = 0 if finding.threat_note else 1
        return (
            group,
            _SEVERITY.get(finding.severity, 9),
            cited,
            -finding.confidence,
            finding.file,
            finding.line,
            finding.rule_id,
            finding.advisory_id,
        )

    ordered = sorted(findings, key=key)
    return [finding.model_copy(update={"number": index}) for index, finding in enumerate(ordered, start=1)]


def prioritize(findings: list[Finding]) -> list[Finding]:
    """Sort by severity and confidence, then assign case ids."""

    ordered = sorted(
        findings,
        key=lambda finding: (
            _SEVERITY[finding.severity],
            -finding.confidence,
            finding.file,
            finding.line,
            finding.rule_id,
            finding.advisory_id,
        ),
    )
    # Ids already minted are claimed first, so a new gap cannot take a carried one.
    seen: set[str] = set()
    keeps: list[bool] = []
    for finding in ordered:
        keep = (
            finding.origin == "assessment"
            and bool(CASE_ID.fullmatch(finding.case_id or ""))
            and finding.case_id not in seen
        )
        if keep:
            seen.add(finding.case_id)
        keeps.append(keep)
    return [
        finding if keep else finding.model_copy(update={"case_id": free_case_id(finding, seen)})
        for finding, keep in zip(ordered, keeps)
    ]
