"""The assessment reading copy shared by Markdown, HTML, PDF, and /finding.

JSON and YAML keep their field names. This module only builds the reading copy.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from html import escape
from pathlib import Path

import yaml

from silentblue.catalog import rule_context
from silentblue.cost import format_usd
from silentblue.models import CoverageLedger, FinalReport, Finding
from silentblue.playbooks import why_it_matters
from silentblue.reach import HYGIENE_SENTENCE, LATENT_SENTENCE
from silentblue.titles import clean_title

_BLUE = "0.310 0.490 0.690"
_LIGHT = "0.910 0.941 0.969"
_ENTRY = re.compile(r"The entry point is [^.]+.")
_INLINE_PATH_CAP = 20
_APPENDIX_DIR_CAP = 25
_APPENDIX_ROW_CAP = 20
_PROSE_LEAD = re.compile(
    r"^(?:If|For|With|From|Return|Use|Set|Move|Apply|Leave|Do|Confirm|Point|Delete|"
    r"Replace|Keep|After|No|This|The|An|A|In|Check|Review|Serve|Send|Attach|Put|Renew|"
    r"Remove|Upgrade|Upgrading|Execute|Strip|Validate|Canonicalize|Restrict|Generate|"
    r"Enforce|Extract|Re-enable|Restore|Fetch|Download|Overwrite|Bind|Terminate|Ensure|"
    r"Place|Default|Load|Escape|Decode|Pass|Track)\s"
)
_STRICT_CODE_LINE = re.compile(
    r"^\s*(?:"
    r"def\s+[A-Za-z_]\w*\s*\("
    r"|class\s+[A-Za-z_]\w*[:(]"
    r"|from\s+[A-Za-z_][\w.]*\s+import\s+"
    r"|import\s+[A-Za-z_][\w.]*"
    r"|(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*="
    r"|[a-z_][\w.]*(?:\[[^\]]+\])?\s*=\s*[^=]"
    r"|[A-Za-z_][\w.]*\(.*\)\s*;?\s*$"
    r"|(?:python\s+-m\s+pip|pip\s+install|npm\s+install|uv\s+lock|poetry\s+update|go\s+get|cargo\s+update)\b"
    r")"
)
_SEVERITIES = ("critical", "high", "medium", "low", "info")
_STAGE_TITLES = {
    "d0": "Scope",
    "d1": "Context",
    "d2": "Review list",
    "d3": "Units",
    "d4": "Model review",
    "d5": "Detectors",
    "d6": "Review stamp",
    "d7": "Dedup",
    "d8": "Rank",
    "d9": "Report",
}
_DROP_SENTENCE = {
    "not_a_sink": "The line is not the call the rule is about.",
    "bound_parameter": "The assembled text is a bound value.",
    "fixed_clause": "The inserted text is a fixed clause.",
    "fixture": "The value is a fixture, not a live credential.",
    "duplicate": "The same rule already covers a nearby line.",
    "mentioned": "The pattern appears only inside a string literal, docstring, or comment.",
    "document": "The file is prose documentation rather than executable code.",
    "already_clear": "The package is not imported by runtime code, or an active manifest already pins a fixed version.",
    "inactive_manifest": "The file is a backup, archive, or unreferenced manifest snapshot.",
}
_SPEC_CACHE: dict | None = None


def _report_spec() -> dict:
    global _SPEC_CACHE
    if _SPEC_CACHE is not None:
        return _SPEC_CACHE
    spec_path = Path(__file__).resolve().parent / "profiles" / "report.yaml"
    try:
        loaded = yaml.safe_load(spec_path.read_text(encoding="utf-8"))
        _SPEC_CACHE = loaded if isinstance(loaded, dict) else {}
    except OSError:
        _SPEC_CACHE = {}
    return _SPEC_CACHE


_STAGE_SENTENCE = {
    "completed": "finished",
    "cached": "used a cached result",
    "not_run": "did not run",
    "skipped": "was skipped",
    "degraded": "finished with a degraded result",
}


@dataclass(frozen=True)
class _Block:
    kind: str
    text: str = ""
    body: str = ""
    rows: tuple[tuple[str, ...], ...] = ()
    code: tuple[str, ...] = ()


def display_prefix(repo_name: str) -> str:
    """The first three letters of the repository name, lowercased."""

    letters = "".join(ch for ch in repo_name if ch.isascii() and ch.isalpha()).lower()
    if not letters:
        return "rep"
    return letters[:3]


def display_id(repo_name: str, number: int) -> str:
    """The reading-copy id, such as sam-1. The case id stays the record."""

    return f"{display_prefix(repo_name)}-{number}"


def assessment_title(repo_name: str, *, partial: bool = False) -> str:
    """One line. A finished review says Assessment. An unfinished review says Partial."""

    name = " ".join(repo_name.split()) or "repository"
    prefix = "SilentBlue "
    suffix = " Partial" if partial else " Assessment"
    if len(prefix) + len(name) + len(suffix) <= 60:
        return prefix + name + suffix
    room = 60 - len(prefix) - len(suffix) - 3
    if room < 1:
        room = 1
    return prefix + name[:room].rstrip() + "..." + suffix


def assessment_date(generated_at: str) -> str:
    text = generated_at.strip()
    if len(text) >= 10 and text[4] == "-" and text[7] == "-":
        return text[:10]
    return text or "undated"


def footer_line(report: FinalReport) -> str:
    return f"SilentBlue version {report.version} Assessment {assessment_date(report.generated_at)}"


def render_markdown(report: FinalReport) -> str:
    """The assessment as Markdown. Color is left to HTML and PDF."""

    lines = _markdown_blocks(_document(report))
    foot = footer_line(report)
    return "\n".join([lines[0], "", foot, "", *lines[1:], "", foot, ""])


def finding_markdown(finding: Finding, index: int, repo_name: str) -> list[str]:
    """One finding, in the same labels the report uses."""

    number = finding.number or index
    return _markdown_blocks(_finding_blocks(repo_name, number, finding))


def render_html(report: FinalReport) -> str:
    """One self-contained HTML file. It loads nothing from the network."""

    spec = _report_spec()
    finding_spec = spec.get("finding") or {}
    index_spec = spec.get("index") or {}
    bar = str(finding_spec.get("bar") or "#4f7db0")
    code_bg = str(finding_spec.get("remediation_code_background") or "#e8f0f7")
    nowrap_rule = (
        "table.index th:first-child, table.index td:first-child { white-space: nowrap; width: 1%; }"
        if index_spec.get("finding_id_nowrap", True)
        else ""
    )
    index_widths = (
        "table.index { table-layout: fixed; }"
        "table.index th:nth-child(2), table.index td:nth-child(2) { width: 5.5rem; white-space: nowrap; }"
        "table.index th:nth-child(3), table.index td:nth-child(3) { width: 3.4rem; white-space: nowrap; }"
        "table.index th:nth-child(4), table.index td:nth-child(4) { width: 14rem; }"
        "table.index th:nth-child(5), table.index td:nth-child(5) { width: auto; }"
    )
    body = "\n".join(_html_block(block) for block in _document(report))
    title = assessment_title(report.repo_name, partial=_partial(report))
    foot = escape(footer_line(report))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{escape(title)}</title>
<style>
body {{ font: 15px/1.5 system-ui, sans-serif; margin: 2rem auto 4rem; max-width: 72rem; color: #1c1917; background: #fff; font-variant-numeric: tabular-nums; }}
h1, h2, h3 {{ color: {bar}; font-weight: 700; }}
h1 {{ font-size: 1.6rem; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
table {{ border-collapse: collapse; width: 100%; margin: 0.6rem 0 1.2rem; }}
th, td {{ text-align: left; padding: 0.35rem 0.6rem; border-bottom: 1px solid #e7e5e4; vertical-align: top; }}
th {{ font-weight: 700; color: {bar}; }}
{nowrap_rule}
{index_widths}
.finding {{ border: 1px solid #e7e5e4; border-left: 4px solid {bar}; padding: 1rem 1.2rem; margin: 1rem 0; scroll-margin-top: 1rem; }}
.finding h3 {{ margin: 0 0 0.6rem; }}
.field {{ margin: 0.35rem 0; line-height: 1.45; }}
.field .label {{ font-weight: 700; }}
.field.inline .value {{ margin-left: 0.25rem; }}
.field.stack .label {{ display: block; margin-bottom: 0.15rem; }}
.field.stack .value {{ display: block; white-space: pre-wrap; }}
.panel {{ margin: 0.75rem 0; padding: 0.65rem 0.8rem; background: #fafaf9; border-left: 3px solid {bar}; }}
.panel h4 {{ margin: 0 0 0.45rem; color: {bar}; font-size: 1rem; }}
.panel .field {{ margin: 0.3rem 0; }}
.repair {{ margin: 0.75rem 0; }}
.repair .label {{ font-weight: 700; display: block; margin-bottom: 0.25rem; }}
.repair .value {{ display: block; white-space: pre-wrap; margin-bottom: 0.4rem; }}
table.index a {{ color: {bar}; text-decoration: underline; font-weight: 700; }}
strong {{ font-weight: 700; }}
pre {{ white-space: pre-wrap; background: {code_bg}; border-left: 3px solid {bar}; padding: 0.7rem 0.8rem; font-family: ui-monospace, Consolas, monospace; margin: 0.4rem 0 0; }}
.footer {{ position: fixed; bottom: 0; left: 0; right: 0; padding: 0.4rem 2rem; background: #fff; color: {bar}; border-top: 1px solid {code_bg}; font-size: 12px; }}
@media print {{
  body {{ margin: 0.6in; margin-bottom: 0.8in; }}
  .finding {{ break-inside: avoid; }}
  a {{ color: inherit; text-decoration: underline; }}
  .footer {{ position: fixed; bottom: 0; }}
}}
</style>
</head>
<body>
{body}
<p class="footer">{foot}</p>
</body>
</html>
"""


def render_pdf(report: FinalReport) -> bytes:
    """Pages drawn from the same blocks as HTML, with the blue and the footer."""

    drawn = _Pdf(footer_line(report), report.repo_name)
    for block in _document(report):
        drawn.block(block)
    return _pdf_document(drawn.finish())


def _document(report: FinalReport) -> list[_Block]:
    count = len(report.findings)
    noun = "finding" if count == 1 else "findings"
    blocks: list[_Block] = [
        _Block("title", assessment_title(report.repo_name, partial=_partial(report))),
        _Block("p", _opening(report)),
    ]
    if _partial(report):
        blocks.append(_Block("h2", "Review"))
        blocks.extend(_Block("p", sentence) for sentence in _review_lines(report))
    product, other = _by_role(report.findings)
    dismissed = [item for item in product if _is_verified_dismissed(item)]
    active_product = [item for item in product if not _is_verified_dismissed(item)]
    product_noun = "product gap" if len(active_product) == 1 else "product gaps"
    blocks.extend(
        [
            _Block("h2", "Summary"),
            _Block("p", f"This assessment reported {len(active_product)} {product_noun}."),
        ]
    )
    unchecked = [
        item for item in active_product if item.origin == "assessment" and item.verification is None
    ]
    if unchecked:
        blocks.append(
            _Block(
                "p",
                f"{len(unchecked)} of them are unchecked model findings: leads from the model review "
                "that have not been verified against the code. Run verify to confirm or dismiss them.",
            )
        )
    if dismissed:
        blocks.append(
            _Block(
                "p",
                f"{len(dismissed)} verified false-positive or low-risk hygiene rows were moved to the Appendix and are excluded from the release gate.",
            )
        )
    if other:
        blocks.append(
            _Block(
                "p",
                f"{len(other)} other open rows (test, specimen, docs, vendor, or generated) stay on the record in the Appendix and are not in that count.",
            )
        )
    blocks.append(_Block("table", rows=_summary_rows(active_product)))
    if report.verification_summary is not None:
        blocks.extend(_verification_blocks(report))
    blocks.append(_Block("h2", "Categories"))
    blocks.append(_Block("p", "The findings are grouped by control category in the table below."))
    blocks.append(_Block("table", rows=_category_rows(active_product)))
    blocks.append(_Block("h2", "Scope"))
    blocks.extend(_Block("p", sentence) for sentence in _scope_sentences(report))
    blocks.extend(_access_blocks(report))
    blocks.append(_Block("h2", "Index"))
    product_count = len(active_product)
    idx_noun = "finding" if product_count == 1 else "findings"
    blocks.append(
        _Block(
            "p",
            f"The index lists {product_count} {idx_noun}. In HTML, each Finding # links to that finding below.",
        )
    )
    if active_product:
        blocks.append(_Block("table", text="index", rows=_index_rows(report, active_product)))
    blocks.append(_Block("h2", "Findings"))
    if active_product:
        blocks.append(
            _Block(
                "p",
                "Each finding states the control, why it matters, the security risk and impact, the evidence, and the replacement code.",
            )
        )
    else:
        blocks.append(_Block("p", "This assessment reported no findings."))
    for index, finding in enumerate(report.findings, start=1):
        if finding.role not in {"", "product"} or _is_verified_dismissed(finding):
            continue
        number = finding.number or index
        blocks.extend(_finding_blocks(report.repo_name, number, finding))

    blocks.append(_Block("h2", "Appendix"))
    blocks.append(_Block("p", "Stage outcomes, non-product rows, closed candidates, and file coverage rollups are recorded below."))
    if report.stages:
        stage_rows: list[tuple[str, ...]] = [("Stage", "Outcome")]
        for name, outcome in report.stages.items():
            stage_rows.append((_STAGE_TITLES.get(name, name), _STAGE_SENTENCE.get(outcome, outcome)))
        blocks.append(_Block("table", rows=tuple(stage_rows)))
    if dismissed:
        blocks.extend(_dismissed_blocks(report, dismissed))
    if other:
        blocks.extend(_other_open_blocks(report, other))
    blocks.extend(_dropped_blocks(report.dropped))
    if report.coverage is not None:
        blocks.extend(_coverage_appendix_blocks(report.coverage))
    blocks.append(_Block("h2", "Record"))
    blocks.append(_Block("p", "The record below is the summary stored with the findings."))
    blocks.append(_Block("p", report.summary))
    return blocks


def matter(finding: Finding) -> tuple[str, str]:
    """Why it matters, then concrete risk/impact. Never claims Latent on an active finding."""

    if finding.verdict == "hygiene":
        return HYGIENE_SENTENCE, "Local test or probe scope only; not exposed on a production runtime path."
    if finding.verdict == "latent":
        latent = str((_report_spec().get("verdict_sentences") or {}).get("latent") or LATENT_SENTENCE)
        return (
            latent,
            "No caller-controlled input reaches this code path in the current call graph; risk activates only if an external route or untrusted input is wired to it later.",
        )

    entry = _entry_line(finding.description)
    if finding.rule_id == "dependency-vulnerable":
        ids = finding.advisory_ids or ([finding.advisory_id] if finding.advisory_id else [])
        adv_text = ", ".join(ids) if ids else "the upstream advisory"
        if finding.component is not None and finding.component.name:
            comp = finding.component
            pkg = f"{comp.ecosystem} {comp.name} {comp.version}".strip()
            fix_hint = (
                f"upgraded to {comp.fixed_version}"
                if comp.fixed_version
                else "updated to a patched upstream release"
            )
            risk_tier = {
                "critical": "high-impact remote exploitation, code execution, or authentication/boundary bypass",
                "high": "remote exploitation, unauthorized data access, request forgery, or severe denial of service",
                "medium": "input-handling bypasses, information disclosure, or resource exhaustion on code paths invoking the library",
            }.get(
                finding.severity,
                "known upstream defects on code paths exercising the affected functionality",
            )
            return (
                f"Runtime code in this repository imports {pkg}, loading a release affected by {adv_text} without the upstream security patch.",
                f"Callers reaching code paths that invoke {comp.name} are exposed to {risk_tier} until {comp.name} is {fix_hint}.",
            )
        return (
            f"This manifest resolves a package version named by {adv_text}.",
            "Runtime code loading the vulnerable package version inherits the upstream defect until the dependency pin is updated.",
        )

    ctx = rule_context(finding.rule_id, verdict=finding.verdict)
    if ctx is not None:
        impact = f"{ctx.impact} {entry}".strip() if entry else ctx.impact
        return ctx.why, impact

    family = (finding.control_family or finding.playbook or "").replace("_", "-")
    pb_why, pb_impact = why_it_matters(family)
    impact = f"{pb_impact} {entry}".strip() if entry else pb_impact
    return pb_why, impact


def _entry_line(description: str) -> str:
    match = _ENTRY.search(description)
    return match.group(0) if match else ""


def _finding_blocks(repo_name: str, number: int, finding: Finding) -> list[_Block]:
    why, impact = matter(finding)
    shown = display_id(repo_name, number)
    title = clean_title(finding.title) or "Finding"
    blocks = [
        _Block("id", shown),
        _Block("field", "Title", body=title),
        _Block("field", "Severity", body=finding.severity),
        _Block("field", "Reference", body=f"{finding.file}:{finding.line}"),
        _Block("field", "Case", body=finding.case_id or "unassigned"),
        _Block("field", "Verdict", body=_verdict_body(finding)),
    ]
    if finding.playbook:
        blocks.append(_Block("field", "Playbook", body=finding.playbook))
    if finding.role:
        blocks.append(_Block("field", "Role", body=finding.role))
    if finding.verification is not None:
        blocks.append(_verification_panel(finding))
    if finding.owner_confirm == "recorded":
        blocks.append(
            _Block("field", "Owner", body="The owner confirmed this test secret. The line hash still matches.")
        )
    elif finding.owner_confirm == "stale":
        blocks.append(_Block("field", "Owner", body="The owner confirm no longer matches this line."))
    if finding.also_at:
        listed = ", ".join(str(line) for line in finding.also_at)
        blocks.append(_Block("field", "Also at", body=f"lines {listed}"))
    if finding.also_in:
        blocks.append(_Block("field", "Also in", body=", ".join(finding.also_in)))
    component = finding.component
    if component is not None and component.purl.startswith("pkg:"):
        blocks.append(
            _Block("field", "Component", body=f"{component.ecosystem} {component.name} {component.version}")
        )
        if component.fixed_version:
            blocks.append(_Block("field", "Fixed version", body=component.fixed_version))
    ids = finding.advisory_ids or ([finding.advisory_id] if finding.advisory_id else [])
    if ids:
        label = "Advisory" if len(ids) == 1 else "Advisories"
        blocks.append(_Block("field", label, body=", ".join(ids)))
    blocks.extend(
        [
            _Block("field", "CVSS", body=_cvss_body(finding)),
            _Block("field", "Description", body=_sentence(finding.description)),
            _Block("field", "Why it matters", body=why),
            _Block("field", "Impact", body=impact),
        ]
    )
    snippet = finding.snippet.strip()
    if snippet:
        blocks.append(_Block("evidence", finding.file, code=tuple(snippet.splitlines())))
    else:
        blocks.append(_Block("field", "Evidence", body="This finding has no source excerpt."))
    if finding.threat_note.strip():
        blocks.append(_Block("field", "Threat model", body=_sentence(finding.threat_note)))
    prose, code = _repair_parts(finding.remediation.strip())
    blocks.append(
        _Block("repair", "Remediation", body=prose or "This finding has no repair text.", code=code)
    )
    return blocks


def _verification_panel(finding: Finding) -> _Block:
    """Structured verification rows instead of one packed sentence."""

    v = finding.verification
    assert v is not None
    rows: list[tuple[str, str]] = [("Verdict", v.verdict)]
    if v.priority and v.priority != "none":
        rows.append(("Priority", v.priority))
    if v.suggested_rule_id and v.suggested_rule_id != finding.rule_id:
        rows.append(("Suggested rule", v.suggested_rule_id))
    if v.via_cluster:
        rows.append(("Cluster", v.via_cluster))
    if v.actual_role:
        rows.append(("Actual role", v.actual_role))
    if v.rationale.strip():
        rows.append(("Rationale", _sentence(v.rationale.strip())))
    if v.defect_hint.strip():
        rows.append(("Defect hint", _sentence(v.defect_hint.strip())))
    if v.adjacent_risk.strip():
        rows.append(("Adjacent risk", _sentence(v.adjacent_risk.strip())))
    if v.missing_context.strip():
        rows.append(("Missing context", _sentence(v.missing_context.strip())))
    if v.evidence_refs:
        cited = ", ".join(f"{ref.file}:{ref.line}" for ref in v.evidence_refs[:8])
        if len(v.evidence_refs) > 8:
            cited += f" (+{len(v.evidence_refs) - 8} more)"
        rows.append(("Evidence", cited))
    if v.proposed_cvss_vector.strip():
        rows.append(("Proposed CVSS", v.proposed_cvss_vector.strip()))
    return _Block("panel", "Verification", rows=tuple(rows))


def _field_stacks(label: str, body: str) -> bool:
    """True when the value should sit under the label instead of after the colon."""

    if "\n" in body:
        return True
    if label in {
        "Description",
        "Why it matters",
        "Impact",
        "Threat model",
        "Remediation",
        "Rationale",
        "Adjacent risk",
        "Missing context",
        "Defect hint",
        "Owner",
    }:
        return True
    return len(body) > 72


def _verdict_body(finding: Finding) -> str:
    if finding.verdict == "latent":
        return str((_report_spec().get("verdict_sentences") or {}).get("latent") or LATENT_SENTENCE)
    return finding.verdict or "detector"


def _repair_parts(text: str) -> tuple[str, tuple[str, ...]]:
    prose: list[str] = []
    code: list[str] = []
    in_fence = False
    for line in text.splitlines() or [text]:
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            if not stripped:
                if code and code[-1] != "":
                    code.append("")
            else:
                code.append(line.rstrip())
            continue
        if not stripped:
            continue
        if not _PROSE_LEAD.match(stripped) and _STRICT_CODE_LINE.match(line):
            code.append(stripped)
        else:
            prose.append(stripped)
    while code and code[-1] == "":
        code.pop()
    return " ".join(prose), tuple(code)


def _partial(report: FinalReport) -> bool:
    return report.metrics.model_review == "incomplete"


def _by_role(findings: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    product = [finding for finding in findings if finding.role in {"", "product"}]
    other = [finding for finding in findings if finding.role not in {"", "product"}]
    return product, other


_DISMISSED_VERIFY = frozenset({"false_positive_pattern", "false_positive_scope", "low_risk_hygiene"})


def _is_verified_dismissed(finding: Finding) -> bool:
    return finding.verification is not None and finding.verification.verdict in _DISMISSED_VERIFY


_ACCESS_STATUS = {
    "gap": "Gap",
    "not_reviewed": "Not reviewed",
    "no_data": "Open, no data seen",
    "public": "Public",
    "protected": "Protected",
}


def _access_blocks(report: FinalReport) -> list[_Block]:
    blocks: list[_Block] = []
    access = report.access
    if access is not None:
        blocks += [_Block("h2", "Access control coverage"), _Block("p", f"{access.sentence()}.")]
        if access.frameworks:
            blocks.append(_Block("p", f"Frameworks analyzed: {', '.join(access.frameworks)}."))
        for name, where in sorted(access.unsupported.items()):
            blocks.append(_Block("p", f"{name} entry points were not analyzed{f' (seen in {where})' if where else ''}."))
        if access.review_candidates:
            if report.profile == "assess":
                blocks.append(_Block("p", f"The model reviewed {access.reviewed} of {access.review_candidates} entry points the static checks left open."))
            else:
                blocks.append(_Block("p", f"The static checks left {access.review_candidates} entry points open. An assess scan reviews them with the model."))
        if access.entries:
            rows: list[tuple[str, ...]] = [("Entry point", "Status", "Location", "Auth check or note")]
            for e in access.entries[:60]:
                detail = e.note or (e.guards[0] if e.guards else "None found")
                rows.append((e.label, _ACCESS_STATUS[e.status], f"{e.file}:{e.line}", detail))
            blocks.append(_Block("table", rows=tuple(rows)))
            if access.total > 60:
                blocks.append(_Block("p", f"Showing 60 of {access.total} entry points. findings.json lists up to 500."))
    partial = report.coverage.partial if report.coverage is not None else {}
    if partial:
        blocks += [_Block("h2", "Files read in part"), _Block("p", "These long files were only partly sent to the model.")]
        rows = [("File", "Unread from line")] + [(p, str(n)) for p, n in sorted(partial.items())[:60]]
        blocks.append(_Block("table", rows=tuple(rows)))
    return blocks


def _verification_blocks(report: FinalReport) -> list[_Block]:
    summary = report.verification_summary
    if summary is None:
        return []
    blocks: list[_Block] = [
        _Block("h2", "Verification"),
        _Block(
            "p",
            f"Second-layer verification ({summary.status}): reviewed {summary.reviewed} findings "
            f"across {summary.clusters_evaluated} clusters ({summary.bulk_triaged} bulk-triaged), "
            f"dismissed {summary.dismissed}, escalated {summary.escalated_from_latent} from latent, "
            f"and left {summary.needs_verification} needing verification.",
        ),
    ]
    # (a) Prioritized action queue grouped by cluster.
    prio_rank = {"P1": 0, "P2": 1, "P3": 2, "": 3, "none": 4}
    grouped: dict[str, list[Finding]] = {}
    for item in report.findings:
        rec = item.verification
        if rec is None or rec.verdict not in {
            "confirmed_actionable",
            "confirmed_misclassified_rule",
            "escalated_from_latent",
            "needs_verification",
        }:
            continue
        if item.role not in {"", "product"}:
            continue
        key = item.cluster_id or item.case_id or f"{item.file}:{item.line}"
        grouped.setdefault(key, []).append(item)
    if grouped:
        queue_rows: list[tuple[str, ...]] = [("Priority", "Verdict", "Rule", "Count", "Representative")]
        ordered = sorted(
            grouped.values(),
            key=lambda members: (
                min(prio_rank.get(m.verification.priority if m.verification else "", 3) for m in members),
                -len(members),
                members[0].rule_id,
            ),
        )
        for members in ordered[:30]:
            rep = members[0]
            rec = rep.verification
            assert rec is not None
            rule_label = (
                f"{rep.rule_id} -> {rec.suggested_rule_id}"
                if rec.suggested_rule_id and rec.suggested_rule_id != rep.rule_id
                else rep.rule_id
            )
            queue_rows.append(
                (
                    rec.priority or "P3",
                    rec.verdict,
                    rule_label,
                    str(len(members)),
                    f"{rep.file}:{rep.line}",
                )
            )
        blocks.append(_Block("p", "Prioritized action queue (grouped by cluster):"))
        blocks.append(_Block("table", rows=tuple(queue_rows)))
    # (b) Escalated from latent.
    escalated = [
        item
        for item in report.findings
        if item.verification is not None and item.verification.verdict == "escalated_from_latent"
    ]
    if escalated:
        esc_rows: list[tuple[str, ...]] = [("Rule", "Location", "Rationale")]
        for item in escalated[:25]:
            esc_rows.append(
                (
                    item.rule_id,
                    f"{item.file}:{item.line}",
                    (item.verification.rationale if item.verification else "")[:140],
                )
            )
        blocks.append(_Block("p", "Wrongly downgraded latent findings escalated back to the release gate:"))
        blocks.append(_Block("table", rows=tuple(esc_rows)))
    # (c) Rule signal vs noise.
    if summary.rule_signal:
        sig_rows: list[tuple[str, ...]] = [("Rule", "Total", "Actionable", "Escalated", "Dismissed", "Needs check")]
        for row in summary.rule_signal[:25]:
            sig_rows.append(
                (
                    str(row.get("rule_id", "")),
                    str(row.get("total", 0)),
                    str(row.get("actionable", 0)),
                    str(row.get("escalated", 0)),
                    str(row.get("dismissed", 0)),
                    str(row.get("needs_verification", 0)),
                )
            )
        blocks.append(_Block("p", "Rule-by-rule signal vs noise:"))
        blocks.append(_Block("table", rows=tuple(sig_rows)))
    # (d) Recurring scanner defect hints.
    if summary.defect_hints:
        hint_rows: list[tuple[str, ...]] = [("Rule", "Count", "Defect hint")]
        for row in summary.defect_hints[:15]:
            hint_rows.append((str(row.get("rule_id", "")), str(row.get("count", 0)), str(row.get("hint", ""))))
        blocks.append(_Block("p", "Recurring scanner defects to tune upstream:"))
        blocks.append(_Block("table", rows=tuple(hint_rows)))
    return blocks


def _dismissed_blocks(report: FinalReport, dismissed: list[Finding]) -> list[_Block]:
    rows: list[tuple[str, ...]] = [("Verdict", "Rule", "Location", "Rationale")]
    for item in dismissed[:_APPENDIX_ROW_CAP]:
        rec = item.verification
        verdict = rec.verdict if rec is not None else "dismissed"
        rationale = (rec.rationale if rec is not None else "")[:140]
        rows.append((verdict, item.rule_id, f"{item.file}:{item.line}", rationale))
    note = (
        f"Verified false positives and low-risk hygiene ({len(dismissed)} total"
        + (f"; showing first {_APPENDIX_ROW_CAP}" if len(dismissed) > _APPENDIX_ROW_CAP else "")
        + "). These stay recorded for audit and are excluded from the release gate."
    )
    return [_Block("p", note), _Block("table", rows=tuple(rows))]


def _review_lines(report: FinalReport) -> list[str]:
    """Concise partial-review notice at the top of the report (counts only, never huge file dumps)."""

    sentences = ["This is a partial assessment. Resume with /scan resume."]
    coverage = report.coverage
    if coverage is not None and coverage.unread:
        sentences.append(
            f"{len(coverage.unread)} review paths remain unread and are listed in the Appendix."
        )
    if coverage is not None:
        skipped = [row for row in coverage.rows if row.model_state.startswith("skipped:")]
        if skipped:
            sentences.append(
                f"{len(skipped)} review paths were skipped and are summarized in the Appendix."
            )
        if coverage.stop == "budget":
            sentences.append("The call budget stopped the review.")
        elif coverage.stop == "owner":
            sentences.append("The owner stopped the review.")
        if coverage.refute == "not_started":
            sentences.append("Refute did not start.")
        if coverage.miss == "not_started":
            sentences.append("Miss did not start.")
    return sentences


def _other_open_blocks(report: FinalReport, other: list[Finding]) -> list[_Block]:
    blocks: list[_Block] = [
        _Block(
            "p",
            "Other open rows: test secrets, specimens, docs, vendor, and generated rows stay visible on the record. "
            "A test secret leaves the release gate after the owner confirm matches the line.",
        )
    ]
    all_rows = _role_rows(report)
    if len(other) <= _APPENDIX_ROW_CAP:
        blocks.append(_Block("table", rows=all_rows))
        return blocks
    counts: dict[tuple[str, str], int] = {}
    for item in other:
        key = (item.role or "other", item.rule_id)
        counts[key] = counts.get(key, 0) + 1
    rollup = [("Role", "Rule", "Count")]
    for (role, rule), num in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        rollup.append((role, rule, str(num)))
    blocks.append(_Block("table", rows=tuple(rollup)))
    blocks.append(
        _Block(
            "p",
            f"Showing the first {_APPENDIX_ROW_CAP} of {len(other)} non-product rows (complete list is in findings.json).",
        )
    )
    blocks.append(_Block("table", rows=all_rows[: _APPENDIX_ROW_CAP + 1]))
    return blocks


def _role_rows(report: FinalReport) -> tuple[tuple[str, ...], ...]:
    rows = [("Role", "Id", "Rule", "Location", "Owner")]
    for index, finding in enumerate(report.findings, start=1):
        if finding.role in {"", "product"}:
            continue
        number = finding.number or index
        rows.append(
            (
                finding.role,
                display_id(report.repo_name, number),
                finding.rule_id,
                f"{finding.file}:{finding.line}",
                _owner_action(finding),
            )
        )
    return tuple(rows)


def _owner_action(finding: Finding) -> str:
    if finding.role == "specimen":
        return "Specimen"
    if finding.role == "docs":
        return "Docs"
    if finding.role == "vendor":
        return "Vendor"
    if finding.role == "generated":
        return "Generated"
    if finding.rule_id == "hardcoded-secret" and finding.owner_confirm == "recorded":
        return "Owner confirmed"
    if finding.rule_id == "hardcoded-secret" and finding.owner_confirm == "stale":
        return "Line changed"
    if finding.role == "test" and finding.rule_id == "hardcoded-secret":
        return "Confirm the value cannot authenticate"
    return "Test"


def _opening(report: FinalReport) -> str:
    kind = "partial assessment" if _partial(report) else f"{report.profile} assessment"
    sentences = [
        f"This Silent Blue {kind} of {report.repo_name} reviews the source controls and the coverage ledger.",
    ]
    if report.profile == "assess":
        sentences.append("The model review is included.")
    if report.advisories == "queried":
        sentences.append("Dependency advisories were queried and are included.")
    elif report.advisories == "degraded":
        sentences.append("The dependency advisory query did not finish.")
    else:
        sentences.append("Dependency advisories were not queried.")
    if report.threat_model == "accepted":
        sentences.append("An accepted threat model orders the findings.")
    elif report.threat_model == "draft":
        sentences.append("A draft threat model is present and does not order the findings.")
    elif report.threat_model == "stale":
        sentences.append("The accepted threat model no longer matches this repository.")
    else:
        sentences.append("No threat model was accepted for this run.")
    observed = report.edge_passed or any(item.origin == "deployment" for item in report.findings)
    if observed:
        sentences.append("Deployment observations are included.")
    else:
        sentences.append("No deployment check is included.")
    if report.hollow:
        sentences.append("This empty result is untrusted because no source was sent for review.")
    return " ".join(sentences)


def _scope_sentences(report: FinalReport) -> list[str]:
    """Scope counts only—file coverage rollups and unread lists live in the Appendix."""

    metrics = report.metrics
    language = metrics.primary_language or "unknown"
    sentences = [
        (
            f"The walk read {metrics.files} files and {metrics.bytes} bytes. "
            f"The primary language is {language}."
        )
    ]
    coverage = report.coverage
    if coverage is not None and coverage.rows:
        if coverage.saturated:
            sentences.append("Coverage is saturated. Every applicable file was checked or skipped with a reason.")
        else:
            sentences.append("Coverage is not saturated. At least one applicable file was not checked.")
        if any(row.model_state for row in coverage.rows):
            if coverage.model_saturated:
                sentences.append("Model coverage is saturated. Every review path was read.")
            else:
                sentences.append(
                    f"Model coverage is not saturated ({metrics.model_paths_read} of {metrics.model_paths} review paths read; "
                    f"{len(coverage.unread)} unread—see Appendix)."
                )
    elif coverage is not None and coverage.unread:
        sentences.append(
            f"{len(coverage.unread)} review paths remain unread (see Appendix)."
        )
    if report.edge_passed:
        sentences.append(
            "The deployment check passed these header controls: " + ", ".join(report.edge_passed) + "."
        )
    estimated = format_usd(metrics.estimated_cost_usd, metrics.rate_known)
    if metrics.model_calls:
        actual = format_usd(metrics.actual_cost_usd, metrics.usage_known and metrics.rate_known)
        sentences.append(
            f"The estimated cost is {estimated} USD, and the actual cost is {actual} USD, "
            f"across {metrics.model_calls} model calls."
        )
    else:
        sentences.append(
            f"The estimated cost is {estimated} USD. This profile made no model calls."
        )
    return sentences


def _summary_rows(findings: list[Finding]) -> tuple[tuple[str, ...], ...]:
    counts = {name: 0 for name in _SEVERITIES}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    rows = [("Severity", "Count")]
    rows.extend((name.capitalize(), str(counts[name])) for name in _SEVERITIES)
    return tuple(rows)


def _category_rows(findings: list[Finding]) -> tuple[tuple[str, ...], ...]:
    header = ("Control category", *(name.capitalize() for name in _SEVERITIES), "Confirmed", "Unsettled")
    buckets: dict[str, dict[str, int]] = {}
    for finding in findings:
        key = finding.control_family or "unspecified"
        bucket = buckets.setdefault(key, {name: 0 for name in (*_SEVERITIES, "confirmed", "unsettled")})
        bucket[finding.severity] = bucket.get(finding.severity, 0) + 1
        if finding.verdict == "inconclusive":
            bucket["unsettled"] += 1
        else:
            bucket["confirmed"] += 1
    if not buckets:
        return (header, ("None", *(["0"] * (len(header) - 1))))
    rows = [header]
    ordered = sorted(buckets, key=lambda item: (-sum(buckets[item][name] for name in _SEVERITIES), item))
    for key in ordered:
        bucket = buckets[key]
        rows.append(
            (
                _category_label(key),
                *(str(bucket[name]) for name in _SEVERITIES),
                str(bucket["confirmed"]),
                str(bucket["unsettled"]),
            )
        )
    return tuple(rows)


def _index_rows(report: FinalReport, shown_findings: list[Finding] | None = None) -> tuple[tuple[str, ...], ...]:
    cols = (_report_spec().get("index") or {}).get("columns")
    if isinstance(cols, list) and len(cols) == 5:
        header = tuple(str(col) for col in cols)
    else:
        header = ("Finding #", "Severity", "CVSS", "Rule", "Title")
    rows = [header]
    items = report.findings if shown_findings is None else shown_findings
    for index, finding in enumerate(items, start=1):
        number = finding.number or index
        score = "-" if finding.cvss_score is None else format(finding.cvss_score, ".1f")
        rule = finding.advisory_id or finding.rule_id
        rows.append((display_id(report.repo_name, number), finding.severity, score, rule, clean_title(finding.title)))
    return tuple(rows)


def _dropped_blocks(dropped: list) -> list[_Block]:
    blocks = [
        _Block(
            "p",
            f"Closed candidates: {len(dropped)} candidates were evaluated and closed before becoming findings.",
        )
    ]
    if not dropped:
        return blocks
    grouped: dict[str, list] = {}
    for item in dropped:
        grouped.setdefault(item.reason, []).append(item)
    table_rows: list[tuple[str, ...]] = [("Close reason", "Count", "Meaning", "Sample locations")]
    for reason in sorted(grouped):
        items = grouped[reason]
        gloss = _DROP_SENTENCE.get(reason, "The candidate was closed for this reason.")
        samples = ", ".join(f"{item.file}:{item.line} ({item.rule_id})" for item in items[:3])
        if len(items) > 3:
            samples += f", +{len(items) - 3} more"
        table_rows.append((reason, str(len(items)), gloss, samples))
    blocks.append(_Block("table", rows=tuple(table_rows)))
    return blocks


def _coverage_appendix_blocks(coverage: CoverageLedger) -> list[_Block]:
    blocks: list[_Block] = []
    if coverage.rows:
        checked = sum(1 for row in coverage.rows if row.families)
        skipped_scope = sum(1 for row in coverage.rows if not row.families)
        blocks.append(
            _Block(
                "p",
                f"File coverage: {checked} files assessed by control detectors, {skipped_scope} outside a language pack or skipped "
                "(complete per-file ledger is stored in findings.json and coverage.json).",
            )
        )
        if len(coverage.rows) <= _INLINE_PATH_CAP:
            small_rows: list[tuple[str, ...]] = [("File", "Language", "Detector status", "Model state")]
            for row in coverage.rows:
                det_state = "assessed" if row.families else (row.reason or "skipped")
                small_rows.append((row.path, row.language or "-", det_state, row.model_state or "-"))
            blocks.append(_Block("table", rows=tuple(small_rows)))
        else:
            dir_stats: dict[str, list[int]] = {}
            for row in coverage.rows:
                norm = row.path.replace("\\", "/")
                top = norm.split("/", 1)[0] + "/" if "/" in norm else "(root)"
                counts = dir_stats.setdefault(top, [0, 0, 0, 0])
                if row.families:
                    counts[0] += 1
                else:
                    counts[1] += 1
                if row.model_state == "read":
                    counts[2] += 1
                elif row.model_state == "unread":
                    counts[3] += 1
            ordered_dirs = sorted(dir_stats.items(), key=lambda kv: (-(kv[1][0] + kv[1][1]), kv[0]))
            rollup_rows: list[tuple[str, ...]] = [
                ("Directory", "Assessed", "Skipped", "Model read", "Model unread")
            ]
            for name, counts in ordered_dirs[:_APPENDIX_DIR_CAP]:
                rollup_rows.append((name, str(counts[0]), str(counts[1]), str(counts[2]), str(counts[3])))
            if len(ordered_dirs) > _APPENDIX_DIR_CAP:
                rem = ordered_dirs[_APPENDIX_DIR_CAP:]
                sums = [sum(item[1][i] for item in rem) for i in range(4)]
                rollup_rows.append(
                    (f"({len(rem)} other directories)", str(sums[0]), str(sums[1]), str(sums[2]), str(sums[3]))
                )
            blocks.append(_Block("table", rows=tuple(rollup_rows)))

    if coverage.unread:
        if len(coverage.unread) <= _INLINE_PATH_CAP:
            blocks.append(_Block("p", "Unread paths: " + ", ".join(coverage.unread) + "."))
        else:
            sample = ", ".join(coverage.unread[:_INLINE_PATH_CAP])
            blocks.append(
                _Block(
                    "p",
                    f"Unread paths ({len(coverage.unread)} total, first {_INLINE_PATH_CAP} shown): {sample}. "
                    "The complete unread path list is in findings.json and coverage.json.",
                )
            )
    skipped_model = [row for row in coverage.rows if row.model_state.startswith("skipped:")]
    if skipped_model:
        shown = ", ".join(f"{row.path} ({row.model_state})" for row in skipped_model[:_INLINE_PATH_CAP])
        suffix = (
            f" (+{len(skipped_model) - _INLINE_PATH_CAP} more in findings.json)"
            if len(skipped_model) > _INLINE_PATH_CAP
            else ""
        )
        blocks.append(_Block("p", f"Skipped paths: {shown}{suffix}."))
    return blocks


def _cvss_body(finding: Finding) -> str:
    if finding.cvss_score is None:
        if finding.rule_id == "dependency-vulnerable":
            return "unrated by upstream advisory"
        return "none"
    if finding.cvss_vector:
        return f"{format(finding.cvss_score, '.1f')} {finding.cvss_vector}"
    version = finding.cvss_version or "3.1"
    return f"{format(finding.cvss_score, '.1f')} (CVSS {version})"


def _sentence(text: str) -> str:
    body = " ".join(text.split())
    if not body:
        return "This section has no text."
    if body[-1] not in ".!?":
        body += "."
    return body


def _category_label(family: str) -> str:
    return " ".join(part.capitalize() for part in family.replace("_", "-").split("-"))


def _markdown_blocks(blocks: list[_Block]) -> list[str]:
    lines: list[str] = []
    for block in blocks:
        if block.kind == "title":
            lines.extend([f"# {block.text}", ""])
        elif block.kind == "h2":
            lines.extend([f"## {block.text}", ""])
        elif block.kind == "id":
            lines.extend([f"## {block.text}", ""])
        elif block.kind == "p":
            lines.extend([block.text, ""])
        elif block.kind == "field":
            if _field_stacks(block.text, block.body):
                lines.extend([f"**{block.text}:**", "", block.body, ""])
            else:
                lines.extend([f"**{block.text}:** {block.body}", ""])
        elif block.kind == "panel":
            lines.extend([f"**{block.text}**", ""])
            for label, value in block.rows:
                if _field_stacks(label, value):
                    lines.extend([f"- **{label}:**", "", f"  {value}", ""])
                else:
                    lines.append(f"- **{label}:** {value}")
            lines.append("")
        elif block.kind == "repair":
            lines.extend([f"**{block.text}:**", "", block.body, ""])
            if block.code:
                lines.extend(_fence("fix", block.code))
                lines.append("")
        elif block.kind == "evidence":
            lines.extend([f"**Evidence:** {block.text}", ""])
            lines.extend(_fence(block.text, block.code))
            lines.append("")
        elif block.kind == "table":
            lines.extend(_markdown_table(block.rows))
            lines.append("")
    return lines


def _markdown_table(rows: tuple[tuple[str, ...], ...]) -> list[str]:
    if not rows:
        return []
    header = "| " + " | ".join(f"**{_md_cell(cell)}**" for cell in rows[0]) + " |"
    rule = "| " + " | ".join("---" for _ in rows[0]) + " |"
    body = [
        "| " + " | ".join(_md_cell(cell) for cell in row) + " |"
        for row in rows[1:]
    ]
    return [header, rule, *body]


def _md_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def _fence(path: str, code: tuple[str, ...]) -> list[str]:
    snippet = "\n".join(code)
    marker = "```"
    while marker in snippet:
        marker += "`"
    return [f"{marker}{path}", *code, marker]


def _html_block(block: _Block) -> str:
    if block.kind == "title":
        return f"<h1>{escape(block.text)}</h1>"
    if block.kind == "h2":
        return f"<h2 id='{escape(_slug(block.text))}'>{escape(block.text)}</h2>"
    if block.kind == "id":
        return (
            f"<article class='finding' id='{escape(block.text)}'>"
            f"<h3>{escape(block.text)}</h3>"
        )
    if block.kind == "p":
        return f"<p>{escape(block.text)}</p>"
    if block.kind == "field":
        return _html_field(block.text, block.body)
    if block.kind == "panel":
        rows = "\n".join(_html_field(label, value) for label, value in block.rows)
        return f"<section class='panel'><h4>{escape(block.text)}</h4>\n{rows}\n</section>"
    if block.kind == "repair":
        body = escape(block.body).replace("\n", "<br>\n")
        code = ""
        if block.code:
            code = f"<pre><code>{escape(chr(10).join(block.code))}</code></pre>"
        return (
            f"<section class='repair'>"
            f"<span class='label'>{escape(block.text)}:</span>"
            f"<span class='value'>{body}</span>{code}</section></article>"
        )
    if block.kind == "evidence":
        code = escape("\n".join(block.code))
        return (
            f"<div class='field stack'>"
            f"<span class='label'>Evidence:</span> "
            f"<span class='value'>{escape(block.text)}</span></div>"
            f"<pre><code>{code}</code></pre>"
        )
    if block.kind == "table":
        css = "index" if block.text == "index" else ""
        return _html_table(block.rows, css)
    return ""


def _html_field(label: str, body: str) -> str:
    stacked = _field_stacks(label, body)
    css = "field stack" if stacked else "field inline"
    value = escape(body).replace("\n", "<br>\n")
    if stacked:
        return (
            f"<div class='{css}'>"
            f"<span class='label'>{escape(label)}:</span>"
            f"<span class='value'>{value}</span></div>"
        )
    return (
        f"<div class='{css}'>"
        f"<span class='label'>{escape(label)}:</span>"
        f"<span class='value'>{value}</span></div>"
    )


def _slug(text: str) -> str:
    kept = "".join(ch.lower() if ch.isalnum() else "-" for ch in text.strip())
    while "--" in kept:
        kept = kept.replace("--", "-")
    return kept.strip("-") or "section"


def _html_table(rows: tuple[tuple[str, ...], ...], css: str = "") -> str:
    if not rows:
        return ""
    head = "".join(f"<th>{escape(cell)}</th>" for cell in rows[0])
    body: list[str] = []
    link_ids = rows[0] and rows[0][0] in {"#", "Finding #", "\\#"}
    for row in rows[1:]:
        cells = []
        for index, cell in enumerate(row):
            shown = escape(cell)
            if index == 0 and link_ids and cell not in {"None", "-"}:
                shown = f"<a href='#{escape(cell)}'>{shown}</a>"
            cells.append(f"<td>{shown}</td>")
        body.append("<tr>" + "".join(cells) + "</tr>")
    attr = f" class='{css}'" if css else ""
    return f"<table{attr}><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"


class _Pdf:
    """One content stream per page. The footer is drawn when the pages are finished."""

    def __init__(self, footer: str, repo_name: str) -> None:
        self.footer = footer
        self.repo_name = repo_name
        self.pages: list[list[str]] = [[]]
        self.y = 740.0

    def page(self) -> list[str]:
        return self.pages[-1]

    def break_page(self) -> None:
        self.pages.append([])
        self.y = 740.0

    def room(self, height: float) -> None:
        if self.y - height < 58:
            self.break_page()

    def text(self, font: str, size: float, x: float, y: float, value: str, color: str = "0 0 0") -> None:
        self.page().extend(
            [
                f"{color} rg",
                "BT",
                f"/{font} {size:.1f} Tf",
                f"1 0 0 1 {x:.1f} {y:.1f} Tm",
                f"({_pdf_escape(value)}) Tj",
                "ET",
            ]
        )

    def fill(self, x: float, y: float, width: float, height: float, color: str) -> None:
        self.page().extend(
            [
                f"{color} rg",
                f"{x:.1f} {y:.1f} {width:.1f} {height:.1f} re",
                "f",
            ]
        )

    def block(self, block: _Block) -> None:
        if block.kind == "title":
            self.room(24)
            self.text("F2", 16, 50, self.y, block.text, _BLUE)
            self.y -= 24
        elif block.kind == "h2":
            self.room(22)
            self.y -= 8
            self.text("F2", 13, 50, self.y, block.text, _BLUE)
            self.y -= 18
        elif block.kind == "id":
            self.room(22)
            self.y -= 8
            self.text("F2", 13, 50, self.y, block.text, _BLUE)
            self.y -= 18
        elif block.kind == "p":
            self._paragraph(block.text, "F1", 11, "0 0 0")
        elif block.kind == "field":
            self._field(block.text, block.body)
        elif block.kind == "panel":
            self.room(18)
            self.text("F2", 11, 50, self.y, block.text, _BLUE)
            self.y -= 16
            for label, value in block.rows:
                self._field(label, value, indent=8)
        elif block.kind == "evidence":
            self._field("Evidence", block.text)
            self._code(block.code)
        elif block.kind == "repair":
            self.room(16)
            self.text("F2", 11, 50, self.y, f"{block.text}:", "0 0 0")
            self.y -= 14
            self._paragraph(block.body, "F1", 11, "0 0 0")
            if block.code:
                self._code(block.code)
        elif block.kind == "table":
            self._table(block.rows)

    def _field(self, label: str, body: str, *, indent: float = 0.0) -> None:
        """Short values stay on the label line; long values wrap under the label."""

        x = 50.0 + indent
        width = max(40, int(92 - indent / 6))
        prefix = f"{label}: "
        if _field_stacks(label, body):
            self.room(16)
            self.text("F2", 11, x, self.y, f"{label}:", "0 0 0")
            self.y -= 14
            self._paragraph(body, "F1", 11, "0 0 0", x=x)
            return
        first_room = max(8, width - len(prefix))
        words = body.split()
        if not words:
            self.room(16)
            self.text("F2", 11, x, self.y, f"{label}:", "0 0 0")
            self.y -= 14
            return
        first = words[0]
        used = [first]
        for word in words[1:]:
            if len(first) + 1 + len(word) > first_room:
                break
            first = f"{first} {word}"
            used.append(word)
        self.room(16)
        self.text("F2", 11, x, self.y, prefix.rstrip(), "0 0 0")
        label_width = max(24.0, len(prefix) * 6.1)
        self.text("F1", 11, x + label_width, self.y, first, "0 0 0")
        self.y -= 14
        rest = words[len(used) :]
        if rest:
            self._paragraph(" ".join(rest), "F1", 11, "0 0 0", x=x)

    def _code(self, lines: tuple[str, ...]) -> None:
        for raw in lines or ("",):
            for piece in _hard(raw, 84):
                self.room(13)
                self.fill(48, self.y - 3, 516, 13, _LIGHT)
                self.text("F3", 9, 54, self.y, piece)
                self.y -= 13

    def _paragraph(
        self, text: str, font: str, size: float, color: str, *, x: float = 50.0
    ) -> None:
        width = 92 if size >= 11 else 100
        if x > 50:
            width = max(40, width - int((x - 50) / 6))
        for line in _wrap_words(text, width) or [""]:
            self.room(size + 4)
            self.text(font, size, x, self.y, line, color)
            self.y -= size + 4

    def _table(self, rows: tuple[tuple[str, ...], ...]) -> None:
        if not rows:
            return
        cols = max(len(row) for row in rows)
        size = 8.0 if cols > 5 else 9.0
        id_col = rows[0][0] == "Finding #"
        if id_col and cols == 5:
            longest = max((len(row[0]) if row else 0) for row in rows)
            id_width = max(len("Finding #"), longest) * size * 0.55 + 10
            severity_width = 58.0
            cvss_width = 36.0
            rule_width = 118.0
            title_width = max(80.0, 512 - id_width - severity_width - cvss_width - rule_width)
            widths = [id_width, severity_width, cvss_width, rule_width, title_width]
        elif id_col and cols > 1:
            longest = max((len(row[0]) if row else 0) for row in rows)
            id_width = max(len("Finding #"), longest) * size * 0.55 + 10
            rest = max(40.0, (512 - id_width) / (cols - 1))
            widths = [id_width, *([rest] * (cols - 1))]
        else:
            widths = [512 / cols] * cols
        line_h = size + 6

        def cell_lines(cell: str, index: int) -> list[str]:
            room = max(4, int(widths[index] / (size * 0.5)) - 1)
            if id_col and index == 0:
                return [cell]
            if id_col and index == cols - 1:
                wrapped = _wrap_words(cell, room) or [""]
                return wrapped[:3]
            if len(cell) > room:
                return [cell[: room - 3] + "..."]
            return [cell]

        def emit(row: tuple[str, ...], bold: bool, y: float) -> int:
            font = "F2" if bold else "F1"
            color = _BLUE if bold else "0 0 0"
            drawn = 1
            pieces = [cell_lines(row[index] if index < len(row) else "", index) for index in range(cols)]
            drawn = max(len(part) for part in pieces)
            for line_index in range(drawn):
                x = 50.0
                for index in range(cols):
                    part = pieces[index]
                    cell = part[line_index] if line_index < len(part) else ""
                    if cell:
                        self.text(font, size, x, y - line_index * line_h, cell, color)
                    x += widths[index]
            return drawn

        header = rows[0]
        self.room(line_h)
        emit(header, True, self.y)
        self.y -= line_h
        for row in rows[1:]:
            title_lines = len(cell_lines(row[-1] if row else "", cols - 1)) if id_col else 1
            need = line_h * title_lines
            if self.y - need < 58:
                self.break_page()
                emit(header, True, self.y)
                self.y -= line_h
            used = emit(row, False, self.y)
            self.y -= line_h * used

    def finish(self) -> list[tuple[list[str], str]]:
        total = len(self.pages)
        finished: list[tuple[list[str], str]] = []
        for number, commands in enumerate(self.pages, start=1):
            header = f"{self.repo_name}  {number} / {total}"
            chrome = []
            chrome.extend(_placed("F1", 9, 50, 770, header, "0 0 0"))
            chrome.extend(_placed("F1", 9, 50, 36, self.footer, _BLUE))
            finished.append((chrome + commands, ""))
        return finished


def _placed(font: str, size: float, x: float, y: float, value: str, color: str) -> list[str]:
    return [
        f"{color} rg",
        "BT",
        f"/{font} {size:.1f} Tf",
        f"1 0 0 1 {x:.1f} {y:.1f} Tm",
        f"({_pdf_escape(value)}) Tj",
        "ET",
    ]


def _wrap_words(text: str, width: int) -> list[str]:
    words = text.split()
    if not words:
        return []
    lines: list[str] = []
    current = ""
    for word in words:
        piece = word if len(word) <= width else word[:width]
        if not current:
            current = piece
            continue
        if len(current) + 1 + len(piece) <= width:
            current = f"{current} {piece}"
        else:
            lines.append(current)
            current = piece
    if current:
        lines.append(current)
    return lines


def _hard(text: str, width: int) -> list[str]:
    if not text:
        return [""]
    return [text[index : index + width] for index in range(0, len(text), width)]


def _pdf_escape(text: str) -> str:
    encoded = text.encode("latin-1", errors="replace").decode("latin-1")
    return encoded.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _pdf_document(pages: list[tuple[list[str], str]]) -> bytes:
    objects: list[bytes] = []

    def add(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    font = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    bold = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
    courier = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
    content_ids: list[int] = []
    for commands, _note in pages:
        stream = "\n".join(commands).encode("latin-1", errors="replace")
        content_ids.append(
            add(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")
        )
    page_ids: list[int] = []
    resources = (
        f"/Resources << /Font << /F1 {font} 0 R /F2 {bold} 0 R /F3 {courier} 0 R >> >>"
    )
    for content_id in content_ids:
        page_ids.append(
            add(
                (
                    "<< /Type /Page /Parent 0 0 R /MediaBox [0 0 612 792] "
                    f"/Contents {content_id} 0 R {resources} >>"
                ).encode()
            )
        )
    kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)
    pages_id = add(f"<< /Type /Pages /Count {len(page_ids)} /Kids [{kids}] >>".encode())
    for page_id in page_ids:
        objects[page_id - 1] = objects[page_id - 1].replace(b"/Parent 0 0 R", f"/Parent {pages_id} 0 R".encode())
    catalog = add(f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode())
    return _serialize(objects, catalog)


def _serialize(objects: list[bytes], root: int) -> bytes:
    header = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"
    chunks = [header]
    offsets = [0]
    cursor = len(header)
    for number, body in enumerate(objects, start=1):
        offsets.append(cursor)
        piece = f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
        chunks.append(piece)
        cursor += len(piece)
    xref_at = cursor
    xref = [f"xref\n0 {len(objects) + 1}\n".encode(), b"0000000000 65535 f \n"]
    for offset in offsets[1:]:
        xref.append(f"{offset:010d} 00000 n \n".encode())
    trailer = (
        f"trailer\n<< /Size {len(objects) + 1} /Root {root} 0 R >>\n"
        f"startxref\n{xref_at}\n%%EOF\n"
    ).encode()
    return b"".join([*chunks, *xref, trailer])
