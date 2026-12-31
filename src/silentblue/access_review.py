"""Early model review of access control, one request path per call.

It runs before the general file review on a reserved share of the budget, so
it still happens when that review stops partway.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

from silentblue.access import Analysis, Checked, analyze, path_packet, review_candidates
from silentblue.models import Finding, RunState
from silentblue.prompts import load_prompt
from silentblue.rank import case_id_for
from silentblue.redact import redact
from silentblue.runtime import StageContext
from silentblue.titles import specific_title

CHECKS = {
    "authentication": ("assessment-auth-bypass", "auth-bypass"),
    "authorization": ("assessment-idor", "idor"),
    "exposure": ("assessment-data-exposure", "data-exposure"),
}
_STATUSES = {"pass", "not_applicable", "gap", "unknown"}
_PACKET_BYTES = 9000


def reserved_calls(candidates: int, max_calls: int, share: float, later: int | None = None) -> int:
    """Calls set aside for this review. At least one when the budget allows it.

    ``later`` is what the rest of the scan needs. A budget with room for that
    and every entry point reviews all of them, even beyond the share.
    """

    if candidates <= 0 or share <= 0 or max_calls < 2:
        return 0
    # A share set below the default is a deliberate limit and is kept.
    if later is not None and share >= 0.25 and candidates + later <= max_calls:
        return candidates
    return min(candidates, max(1, math.floor(max_calls * share)))


def later_calls(units: int, sections: int) -> int:
    """Room kept for the file review, the miss pass, and some verification."""

    return 3 * units + sections


def _candidates(result: Analysis, review_paths: list[str] | None) -> list[Checked]:
    rows = review_candidates(result)
    if review_paths is None:
        return rows
    listed = set(review_paths)
    return [c for c in rows if c.entry.file in listed or any(f.file in listed for f in c.path)]


def run_access_review(state: RunState, ctx: StageContext) -> RunState:
    from silentblue.assess import _add_new, _map_work, _state_dir, _store_reply, _threat_card

    if state.scope is None or ctx.client is None or not state.review_paths:
        return state
    repo = Path(state.repo)
    budgets = ctx.config.budgets
    result = analyze(repo, [f.path for f in state.scope.files], ctx.config.scope)
    candidates = _candidates(result, state.review_paths)
    reviews = dict(state.access_reviews)
    left = [c for c in candidates if c.key not in reviews]
    later = None
    if len(left) > reserved_calls(len(left), ctx.config.model.max_calls, budgets.access_review_share):
        from silentblue.assess import extra_section_calls, retryable_units

        done = set(state.reviewed_units) - set(retryable_units(state))
        open_units = [u for u in state.units if u.unit_id not in done]
        sizes = {f.path: f.size for f in state.scope.files}
        sections = sum(extra_section_calls(repo, sizes, u.paths, max(1, len(u.paths)),
                                           budgets.max_excerpt_bytes, budgets.max_sections_per_file) for u in open_units)
        later = later_calls(len(open_units), sections)
    allowance = reserved_calls(len(left), ctx.config.model.max_calls, budgets.access_review_share, later)
    todo = left[:allowance]
    if not todo:
        return state
    prompt = load_prompt("assess-access", repo=repo)
    card = _threat_card(repo, _state_dir(ctx), output_dir=getattr(ctx, "output_dir", None), cwd=getattr(ctx, "cwd", None))
    cost_cap = budgets.max_cost_usd * budgets.access_review_share if budgets.max_cost_usd is not None else None
    ctx.note_status(f"access review: {len(todo)} of {len(left)} unresolved entry points")

    def worker(item: Checked):
        if cost_cap is not None and ctx.spent_now() >= cost_cap:
            return item, None, []
        packet, shown = path_packet(result, item, _PACKET_BYTES)
        raw = ctx.complete(prompt.system, prompt.render_user(threat_card=card, packet=packet))
        _store_reply(ctx, repo, state.run_id, raw if raw is not None else "(no reply)")
        if raw is None:
            return item, None, []
        outcome, found = read_reply(raw, item, shown, result)
        return item, outcome, found

    findings = list(state.findings)
    for item, outcome, found in _map_work(ctx, todo, worker):
        if outcome is None:
            continue
        reviews[item.key] = outcome
        _add_new(findings, found)
        state = ctx.stamp(state.model_copy(update={"findings": findings, "access_reviews": dict(reviews)}))
        if ctx.store is not None:
            ctx.store.save("d4", state, complete=False)
    return ctx.stamp(state.model_copy(update={"findings": findings, "access_reviews": reviews}))


def read_reply(raw: str, item: Checked, shown: set[tuple[str, int]], result: Analysis) -> tuple[str, list[Finding]]:
    """Turn one reply into an outcome. A missing or unsupported answer stays unknown."""

    from silentblue.assess import _as_line, _parse_json_object

    try:
        data = _parse_json_object(raw)
    except (json.JSONDecodeError, ValueError):
        return "unknown: The model's reply could not be read.", []
    checks = data.get("checks")
    if not isinstance(checks, dict):
        return "unknown: The model's reply did not answer the access checks.", []
    found: list[Finding] = []
    unknown: list[str] = []
    statuses: dict[str, str] = {}
    for name, (rule_id, category) in CHECKS.items():
        ans = checks.get(name)
        if not isinstance(ans, dict):
            unknown.append(f"{name} was not answered")
            continue
        status = str(ans.get("status") or "").strip().lower()
        reason = str(ans.get("reason") or "").strip()
        file = str(ans.get("file") or "").replace("\\", "/")
        line = _as_line(ans.get("line"))
        cited = isinstance(line, int) and (file, line) in shown
        if status not in _STATUSES:
            unknown.append(f"{name} was not answered")
            continue
        if status == "unknown":
            unknown.append(f"{name}: {reason or 'more context needed'}")
            continue
        if status in {"pass", "gap"} and not cited:
            unknown.append(f"{name}: no cited line from the evidence")
            continue
        statuses[name] = status
        if status == "gap":
            found.append(_finding(item, result, rule_id, category, file, line, ans, reason))
    if found:
        return "gap", found
    if unknown:
        return "unknown: " + redact("; ".join(unknown))[:280], []
    if statuses.get("authentication") == "not_applicable" and not item.guards:
        return "public", []
    return "ok", []


def _finding(item: Checked, result: Analysis, rule_id: str, category: str, file: str, line: int, ans: dict, reason: str) -> Finding:
    from silentblue.playbooks import playbook_for

    e = item.entry
    impact = redact(str(ans.get("impact") or reason or "An access control is missing on this request path.").strip())[:800]
    steps = [f"{e.label} ({e.file}:{e.line})"]
    if (e.handler.file, e.handler.start) not in {(e.file, e.line), (file, line)}:
        steps.append(f"handler {e.handler.name} ({e.handler.file}:{e.handler.start})")
    if (file, line) != (e.file, e.line):
        steps.append(f"missing control ({file}:{line})")
    book = playbook_for("access-control")
    fix = str(ans.get("recommendation") or "").strip() or (book.remediation if book else "Add the missing access check.")
    return Finding(
        case_id=case_id_for(file, line, rule_id),
        rule_id=rule_id,
        control_family="access-control",
        severity="high",
        title=specific_title(str(ans.get("title") or ""), rule_id=rule_id, file=file, description=impact),
        file=file,
        line=line,
        description=f"{impact} Request path: {' -> '.join(steps)}.",
        remediation=redact(fix)[:4000],
        snippet=redact(result.inventory.line(file, line))[:240],
        confidence=0.6,
        origin="assessment",
        playbook="access-control",
        category=category,
        verdict="confirmed",
    )
