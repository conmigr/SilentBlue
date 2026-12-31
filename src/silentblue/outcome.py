"""A plain account of what a scan did, why it stopped short, and what to do next.

The one-line scan message stays for manifests and scripts. This block is for
the person at the terminal: counts by cause, findings by source, and one next
step that will actually move the run forward.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Literal

from silentblue.models import FinalReport, RunState
from silentblue.reach import product_gap

Surface = Literal["session", "cli"]

_PROVIDER_LOAD = frozenset({"timeout", "rate limited", "server error", "unreachable"})


@dataclass(frozen=True)
class ReviewTally:
    """Units of the model review, by what happened to each one."""

    paths: int = 0
    paths_read: int = 0
    units: int = 0
    read: int = 0
    unusable: int = 0
    failed: Counter = field(default_factory=Counter)
    no_excerpt: int = 0
    not_started: int = 0

    @property
    def failed_total(self) -> int:
        return sum(self.failed.values())

    @property
    def retryable(self) -> int:
        return self.unusable + self.failed_total + self.not_started


def review_tally(state: RunState, report: FinalReport) -> ReviewTally:
    reviewed = set(state.reviewed_units)
    read = unusable = no_excerpt = not_started = 0
    failed: Counter = Counter()
    for unit in state.units:
        if unit.unit_id not in reviewed:
            not_started += 1
            continue
        reasons = [state.review_skips[path] for path in unit.paths if path in state.review_skips]
        if not reasons:
            read += 1
            continue
        reason = reasons[0]
        if reason == "unparsed":
            unusable += 1
        elif reason.startswith("call failed"):
            label = reason.split(":", 1)[1].strip() if ":" in reason else "call failed"
            failed[label or "call failed"] += 1
        else:
            no_excerpt += 1
    return ReviewTally(
        paths=report.metrics.model_paths,
        paths_read=report.metrics.model_paths_read,
        units=len(state.units),
        read=read,
        unusable=unusable,
        failed=failed,
        no_excerpt=no_excerpt,
        not_started=not_started,
    )


def scan_outcome(
    report: FinalReport,
    state: RunState,
    *,
    profile: str,
    workers: int,
    max_calls: int,
    budget_exhausted: bool,
    owner_stopped: bool,
    surface: Surface = "session",
    repo: str = "<repo>",
    warnings: list[str] | None = None,
    cost_cap: float | None = None,
    calls_needed: int = 0,
    calls_now: int | None = None,
) -> list[str]:
    """Lines that say what happened, why, and the single next step."""

    lines = ["Outcome"]
    tally = review_tally(state, report) if profile == "assess" and state.units else None
    if tally is not None:
        lines.extend(_review_lines(tally))
        if state.review_partial:
            lines.append(f"    read in part      {len(state.review_partial):,} long files (later lines were not sent to the model)")
    if report.access is not None:
        lines.append(f"  Access control {report.access.sentence()}")
    lines.extend(_finding_lines(report))
    gate = _gate_reasons(report)
    lines.append(f"  Release gate   {'failed: ' + '; '.join(gate) if gate else 'passed'}")
    for warning in warnings or []:
        lines.append(f"  Warning        {warning}")
    why = _why(tally, workers=workers, max_calls=max_calls, budget_exhausted=budget_exhausted, owner_stopped=owner_stopped)
    follow_up_open = profile == "assess" and ("stopped" in {state.refute_status, state.miss_status}
                                              or state.verify_status == "partial")
    review_open = tally is not None and tally.paths_read < tally.paths and tally.retryable > 0
    if review_open or follow_up_open:
        lines.extend(_progress_lines(state, max_calls, calls_now, calls_needed))
    if follow_up_open and not review_open:
        if owner_stopped:
            why = "The run was stopped before the follow-up checks finished."
        elif cost_cap is not None:
            why = f"The cost ceiling (${cost_cap:g}) was reached before the follow-up checks finished."
        else:
            why = f"The call budget (max_calls={max_calls:,}) ran out before the follow-up checks finished."
        lines.append(f"  Why            {why}")
        lines.append(f"  Next step      {_continue(surface, repo, calls_needed, 'the rest')}")
        return lines
    if cost_cap is not None and not owner_stopped and why.startswith("The call budget"):
        why = f"The cost ceiling (${cost_cap:g}) was reached before every listed file was read."
    if why:
        lines.append(f"  Why            {why}")
    lines.append(
        f"  Next step      "
        + _next_step(
            report,
            tally,
            workers=workers,
            budget_exhausted=budget_exhausted,
            owner_stopped=owner_stopped,
            surface=surface,
            repo=repo,
            calls_needed=calls_needed,
        )
    )
    return lines


def stopped_at(state: RunState) -> str:
    """Where an unfinished assess run is."""

    from silentblue.assess import _successfully_read, retryable_units

    left = len(state.units) - len(set(state.reviewed_units)) + len(retryable_units(state))
    if left > 0:
        return f"Stopped in file review with {len(_successfully_read(state)):,} of {len(state.review_paths):,} files read"
    if state.refute_status == "stopped":
        return f"Stopped in the refute pass after {len(state.refute_done):,} findings"
    if state.miss_status == "stopped":
        return f"Stopped in the miss pass after {len(state.miss_done):,} files"
    if state.verify_status == "partial":
        checked = sum(1 for f in state.findings if f.verification is not None)
        return f"Stopped in verification with {checked:,} of {len(state.findings):,} findings checked"
    return "File review finished"


def _progress_lines(state: RunState, max_calls: int, calls_now: int | None, needed: int) -> list[str]:
    used = state.model_calls if calls_now is None else calls_now
    total = f", {state.model_calls:,} in total" if used != state.model_calls else ""
    lines = [
        f"  Progress       {stopped_at(state)}. Finished work is saved.",
        f"    calls used        {used:,} of {max_calls:,} allowed{total}",
    ]
    if needed:
        lines.append(f"    calls to finish   about {needed:,} more")
    return lines


def _continue(surface: Surface, repo: str, needed: int, what: str) -> str:
    resume = _resume(surface, repo)
    if surface == "session":
        return f"{resume} continues with {what}. {resume} N sets how many more calls to allow."
    flag = f" --max-calls {needed}" if needed else ""
    return f"{resume}{flag} continues with {what}."


def _resume(surface: Surface, repo: str) -> str:
    return "/scan resume" if surface == "session" else f"silentblue scan --repo {repo} --profile assess --resume"


def _review_lines(tally: ReviewTally) -> list[str]:
    percent = (100 * tally.paths_read // tally.paths) if tally.paths else 100
    state = "complete" if tally.paths and tally.paths_read == tally.paths else "partial"
    lines = [
        f"  Model review   {state}: {tally.paths_read:,} of {tally.paths:,} listed files read ({percent}%)",
        f"    read              {tally.read:,} units",
    ]
    if tally.unusable:
        lines.append(
            f"    reply unusable    {tally.unusable:,} units (the model answered, but not in the shape the review needs)"
        )
    if tally.failed:
        causes = ", ".join(f"{label} {count:,}" for label, count in tally.failed.most_common())
        lines.append(f"    call failed       {tally.failed_total:,} units ({causes})")
    if tally.not_started:
        lines.append(f"    not started       {tally.not_started:,} units")
    if tally.no_excerpt:
        lines.append(f"    unreadable        {tally.no_excerpt:,} units (no text to send)")
    return lines


def _finding_lines(report: FinalReport) -> list[str]:
    product = [finding for finding in report.findings if product_gap(finding)]
    unchecked = [f for f in product if f.origin == "assessment" and f.verification is None]
    model_checked = [f for f in product if f.origin == "assessment" and f.verification is not None]
    detectors = len(product) - len(unchecked) - len(model_checked)
    other = len(report.findings) - len(product)
    noun = "product gap" if len(product) == 1 else "product gaps"
    lines = [f"  Findings       {len(product):,} {noun}"]
    if product:
        lines.append(f"    detectors         {detectors:,} (rule matches in the code)")
        if model_checked:
            lines.append(f"    model, verified   {len(model_checked):,}")
        if unchecked:
            lines.append(f"    model, unchecked  {len(unchecked):,} (leads from the model review; not yet verified)")
    if other:
        lines.append(f"    other open rows   {other:,} (tests, docs, samples, hygiene; not in the release gate)")
    return lines


def _gate_reasons(report: FinalReport) -> list[str]:
    reasons: list[str] = []
    if report.metrics.model_review == "incomplete":
        reasons.append("model review incomplete")
    product = sum(1 for finding in report.findings if product_gap(finding))
    if product:
        reasons.append(f"{product:,} {'product gap' if product == 1 else 'product gaps'} open")
    return reasons


def _dominant_failure(tally: ReviewTally) -> str:
    if not tally.failed:
        return ""
    return tally.failed.most_common(1)[0][0]


def _why(
    tally: ReviewTally | None,
    *,
    workers: int,
    max_calls: int,
    budget_exhausted: bool,
    owner_stopped: bool,
) -> str:
    if tally is None or tally.paths_read >= tally.paths:
        return ""
    if owner_stopped:
        return "The review was stopped before every file was read."
    top = _dominant_failure(tally)
    biggest = max(tally.failed_total, tally.unusable, tally.not_started if budget_exhausted else 0)
    if top == "credential":
        return "The provider rejected the API key, so the review could not continue."
    if top in _PROVIDER_LOAD and tally.failed_total == biggest:
        cause = {
            "timeout": "timed out",
            "rate limited": "rate limited the requests",
            "server error": "returned server errors",
            "unreachable": "could not be reached",
        }[top]
        return (
            f"Most failed calls {cause}. {workers} parallel workers is likely more than the provider accepts at once."
            if top != "unreachable"
            else "The model endpoint could not be reached for most failed calls. Check the network or SILENTBLUE_BASE_URL."
        )
    if tally.unusable and tally.unusable == biggest:
        return "The model answered, but many replies were not the JSON the review needs, even after one retry."
    if budget_exhausted or tally.not_started:
        return f"The call budget (max_calls={max_calls:,}) ran out before every listed file was read."
    return "Some listed files were not read."


def _next_step(
    report: FinalReport,
    tally: ReviewTally | None,
    *,
    workers: int,
    budget_exhausted: bool,
    owner_stopped: bool,
    surface: Surface,
    repo: str,
    calls_needed: int = 0,
) -> str:
    session = surface == "session"
    resume = _resume(surface, repo)
    if tally is not None and tally.paths_read < tally.paths:
        pending = f"{tally.retryable:,} units"
        top = _dominant_failure(tally)
        if owner_stopped:
            return f"{_cap(resume)} continues with the {pending} left."
        if top == "credential":
            return f"Fix SILENTBLUE_API_KEY in ~/.silentblue/.env, then {resume}."
        if top in _PROVIDER_LOAD and tally.failed_total >= tally.unusable:
            lower = max(2, workers // 2)
            if top == "unreachable":
                return f"Check the connection, then {resume} (retries {pending})."
            setting = f"/budget workers {lower}" if session else f"set SILENTBLUE_WORKERS={lower}"
            return f"{_cap(setting)}, then {resume} (retries {pending})."
        if tally.unusable and tally.unusable >= tally.not_started:
            return (
                f"{_cap(resume)} retries {pending}. If replies stay unusable, set a stronger "
                "SILENTBLUE_MODEL (a new model starts a new review instead of resuming)."
            )
        if budget_exhausted or tally.not_started:
            return _continue(surface, repo, calls_needed, f"the {pending} left")
        return f"{_cap(resume)} (retries {pending})."
    product = [finding for finding in report.findings if product_gap(finding)]
    unchecked = sum(1 for f in product if f.origin == "assessment" and f.verification is None)
    if unchecked:
        verify = "/verify" if session else f"silentblue verify --repo {repo}"
        return f"{verify} checks the {unchecked:,} unchecked model findings against the code."
    if product:
        look = "/findings lists them; /report opens the full report." if session else "Open latest.html in the report folder."
        return look
    return "Nothing is blocking the release gate."


def verify_outcome(
    before: list,
    after: list,
    *,
    status: str,
    dismissed: int,
    call_failures: list[str],
    budget_exhausted: bool,
    owner_stopped: bool,
    workers: int,
    max_calls: int,
    surface: Surface = "session",
    repo: str = "<repo>",
    cost_cap: float | None = None,
    calls_needed: int = 0,
) -> list[str]:
    """What verification changed, what is still unchecked, and the next step."""

    session = surface == "session"
    open_before = sum(1 for f in before if product_gap(f))
    gaps = [f for f in after if product_gap(f)]
    unchecked = [f for f in gaps if f.verification is None and f.rule_id != "dependency-vulnerable"]
    checked = sum(1 for f in gaps if f.verification is not None)
    advisories = sum(1 for f in gaps if f.rule_id == "dependency-vulnerable")
    failed = Counter(call_failures)
    state = "finished" if status == "completed" else "partial" if status == "partial" else status
    lines = [
        "Outcome",
        f"  Verify         {state}: product gaps {open_before:,} before, {len(gaps):,} after",
        f"    dismissed         {dismissed:,} (false positive or low-risk hygiene; moved to the Appendix)",
        f"    still open        {checked:,} checked and kept",
    ]
    if unchecked:
        lines.append(f"    not checked       {len(unchecked):,} (still open until verified)")
    if advisories:
        lines.append(f"    dependency rows   {advisories:,} (OSV advisories; fixed by upgrading, not verified by the model)")
    if failed:
        causes = ", ".join(f"{label} {count:,}" for label, count in failed.most_common())
        lines.append(f"    calls failed      {sum(failed.values()):,} ({causes})")
    gate = f"failed: {len(gaps):,} product gaps open" if gaps else "passed"
    if status == "partial":
        gate = f"failed: verification partial; {len(gaps):,} product gaps open" if gaps else "failed: verification partial"
    lines.append(f"  Release gate   {gate}")
    again = "/verify" if session else f"silentblue verify --repo {repo}"
    top = failed.most_common(1)[0][0] if failed else ""
    if owner_stopped and unchecked:
        lines.append("  Why            Verification was stopped before every finding was checked.")
        lines.append(f"  Next step      {again} continues with the {len(unchecked):,} unchecked findings.")
    elif top == "credential":
        lines.append("  Why            The provider rejected the API key.")
        lines.append(f"  Next step      Fix SILENTBLUE_API_KEY (or SILENTBLUE_VERIFY_API_KEY), then {again}.")
    elif top in _PROVIDER_LOAD and unchecked:
        lower = max(2, workers // 2)
        setting = f"/budget workers {lower}" if session else f"set SILENTBLUE_WORKERS={lower}"
        lines.append(f"  Why            Most failed calls: {top}. {workers} parallel workers may be more than the provider accepts.")
        lines.append(f"  Next step      {_cap(setting)}, then {again} (checks the {len(unchecked):,} left).")
    elif cost_cap is not None and unchecked:
        lines.append(f"  Why            The cost ceiling (${cost_cap:g}) was reached.")
        lines.append(f"  Next step      {again} continues with a fresh ${cost_cap:g} for the {len(unchecked):,} left.")
    elif budget_exhausted and unchecked:
        lines.append(f"  Why            The call budget (max_calls={max_calls:,}) ran out.")
        if calls_needed:
            lines.append(f"    calls to finish   about {calls_needed:,} more")
        if session:
            step = f"{again} checks the {len(unchecked):,} left. {again} N sets how many more calls to allow."
        else:
            flag = f" --max-calls {calls_needed}" if calls_needed else ""
            step = f"{again}{flag} checks the {len(unchecked):,} left."
        lines.append(f"  Next step      {step}")
    elif gaps:
        look = "/findings lists them; /report opens the full report." if session else "Open latest.html in the report folder."
        lines.append(f"  Next step      Fix or triage the {len(gaps):,} open product gaps. {look}")
    else:
        lines.append("  Next step      Nothing is blocking the release gate.")
    return lines


def _cap(text: str) -> str:
    if not text or text.startswith(("/", "silentblue ")):
        return text
    return text[:1].upper() + text[1:]
