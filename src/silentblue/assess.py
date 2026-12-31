"""Assessment stages. Prompts ask for control evidence and a typed JSON object."""

from __future__ import annotations

import json
import re
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from silentblue.access import MODEL_ACCESS_RULES as _MODEL_ACCESS_RULES
from silentblue.access import analyze as _analyze_access
from silentblue.access import cites_control, is_access_finding
from silentblue.errors import UsageError
from silentblue.evidence import (
    fixture_secret,
    instructional_secret,
    is_document,
    literal_masks,
    live_secret,
    placeholder_credential,
    protocol_label,
    quote_only,
    sql_clusters,
)
from silentblue.graph import build_graph
from silentblue.manifests import active_requirement_files, is_inactive_manifest
from silentblue.models import (
    CASE_ID,
    DroppedFinding,
    Finding,
    RunState,
    Severity,
    WorkUnit,
)
from silentblue.paths import is_reparse_point, is_within
from silentblue.playbooks import PLAYBOOKS, Playbook, playbook_for
from silentblue.prompts import load_prompt
from silentblue.rank import case_id_for, distinct_case_ids, free_case_id
from silentblue.roles import path_role
from silentblue.titles import specific_title
from silentblue.reviewlist import build_review_list, save_reply, save_review_list
from silentblue.scope import is_review_path, is_source_path
from silentblue.redact import redact
from silentblue.runtime import StageContext

def _system_prompt(repo: Path | None = None) -> str:
    return load_prompt("assess-system", repo=repo).system


_SYSTEM = load_prompt("assess-system").system
_FAMILIES = ", ".join(sorted(PLAYBOOKS))
_PRIORITY_WORDS = (
    "auth",
    "login",
    "token",
    "session",
    "secret",
    "password",
    "middleware",
    "crypto",
    "config",
    "api",
    "csrf",
    "jwt",
    "rate",
    "pickle",
    "redirect",
    "buffer",
    "overflow",
    "i2c",
    "spi",
    "memcpy",
    "strcpy",
    "uninitialized",
)
_REVIEW = "review"


class _ObjectiveDraft(BaseModel):
    model_config = ConfigDict(extra="ignore")

    control_family: str
    title: str
    rationale: str = ""
    paths: list[str] = []


class _ObjectiveList(BaseModel):
    model_config = ConfigDict(extra="ignore")

    objectives: list[_ObjectiveDraft] = []


class _GapDraft(BaseModel):
    model_config = ConfigDict(extra="ignore")

    control_family: str
    playbook: str
    title: str
    file: str
    line: int
    description: str
    remediation: str = ""
    severity: str = "medium"
    confidence: float = 0.5


class _GapList(BaseModel):
    model_config = ConfigDict(extra="ignore")

    gaps: list[_GapDraft] = []


class _ReviewDraft(BaseModel):
    model_config = ConfigDict(extra="ignore")

    verdict: str
    reason: str = ""


def prepare_graph(ctx: StageContext, state: RunState) -> None:
    """Build the symbol graph once the scope exists. It stays in memory."""

    if ctx.graph_ready or state.scope is None or ctx.config.profile != "assess":
        return
    ctx.graph = build_graph(Path(state.repo), state.scope)
    ctx.graph_ready = True


def run_d2(state: RunState, ctx: StageContext) -> RunState:
    """Write the model file list before any model call, and carry open model findings."""

    if state.scope is None:
        raise UsageError("scope is missing")
    repo = Path(state.repo)
    state_dir = _state_dir(ctx)
    paths, note = build_review_list(
        repo,
        state.scope,
        state_dir,
        output_dir=getattr(ctx, "output_dir", None),
        cwd=getattr(ctx, "cwd", None),
    )
    from silentblue.detectors import detect

    detected, _detect_dropped = detect(repo, state.scope)
    unsettled: list[Finding] = []
    added = False
    for finding in detected:
        if finding.verdict != "inconclusive":
            continue
        if finding.file not in paths:
            paths.append(finding.file)
            added = True
        unsettled.append(
            finding.model_copy(
                update={"case_id": finding.case_id or case_id_for(finding.file, finding.line, finding.rule_id)}
            )
        )
    if added:
        note = f"{note} Files with unsettled detector findings were added."
    save_review_list(state_dir, repo, state.run_id, paths, note)
    carried = _carried_findings(
        repo,
        ctx.config.output.dirname,
        state,
        output_dir=getattr(ctx, "output_dir", None),
        cwd=getattr(ctx, "cwd", None),
    )
    return ctx.stamp(
        state.model_copy(
            update={
                "objectives": [],
                "review_paths": paths,
                "review_note": note,
                "findings": distinct_case_ids([*carried, *unsettled]),
            }
        )
    )


def run_d3(state: RunState, ctx: StageContext) -> RunState:
    """Cut the saved file list into units. No model call and no unit cap."""

    cap = max(1, ctx.config.budgets.max_files_per_unit)
    units: list[WorkUnit] = []
    paths = list(state.review_paths)
    for index, start in enumerate(range(0, len(paths), cap), start=1):
        units.append(
            WorkUnit(
                unit_id=f"m{index}",
                control_family=_REVIEW,
                title="Source review",
                rationale=state.review_note or "Read these files.",
                paths=paths[start : start + cap],
            )
        )
    return ctx.stamp(state.model_copy(update={"units": units}))


def run_d4(state: RunState, ctx: StageContext) -> RunState:
    """Read each unit. A bad reply is retried once. A cited line is kept."""

    from silentblue.access_review import run_access_review

    state = run_access_review(state, ctx)
    partial = dict(state.review_partial)
    rounds = dict(state.review_rounds)
    findings = list(state.findings)
    dropped = list(state.dropped)
    retry = set(retryable_units(state))
    reviewed = [unit_id for unit_id in state.reviewed_units if unit_id not in retry]
    review_skips = {
        path: reason for path, reason in state.review_skips.items() if not retryable_skip(reason)
    }
    if retry:
        ctx.note_status(f"retrying {len(retry)} units that failed or returned an unusable reply")
        ctx.degraded = False
        state = state.model_copy(update={"degraded": False})
    review_stop = ""  # a resumed run starts with a fresh decision
    done = set(reviewed)
    pending = [unit for unit in state.units if unit.unit_id not in done]
    pending_by_id = {unit.unit_id: unit for unit in pending}
    repo = Path(state.repo)
    carried = [
        item
        for item in findings
        if item.origin == "assessment" or item.verdict == "inconclusive"
    ]
    cleared_keys = list(state.cleared_keys)
    known_rows = _known_rows(state, ctx)
    queued = len({path for unit in state.units for path in unit.paths})
    source_files = 0
    if state.scope is not None:
        source_files = sum(1 for item in state.scope.files if is_source_path(item.path, item.language))
    ctx.note_progress(
        units_total=len(state.units),
        units_done=len(reviewed),
        files_queued=queued,
        source_files=source_files,
        model_calls=ctx.model_calls,
    )

    def worker(unit: WorkUnit) -> tuple[str, list[Finding], list[DroppedFinding], list[str], list[str], str]:
        ctx._local.partial = {}
        ctx._local.rounds = rounds.get(unit.unit_id, 0)
        outcome = _review_unit(repo, unit, ctx, carried, known_rows, state.run_id)
        with ctx._lock:
            for path in unit.paths:
                partial.pop(path, None)
            partial.update(ctx._local.partial)
            rounds.pop(unit.unit_id, None)
            if outcome[5] == "budget" and ctx._local.rounds:
                rounds[unit.unit_id] = ctx._local.rounds
        return outcome

    for unit_id, found, lost, cleared, confirmed, status in _map_work(ctx, pending, worker):
        if cleared:
            gone = set(cleared)
            for item in findings:
                if item.case_id in gone:
                    cleared_keys.append(f"{item.file}|{item.line}|{item.rule_id}")
            findings = [item for item in findings if item.case_id not in gone]
        if confirmed:
            accepted = set(confirmed)
            findings = [
                item.model_copy(update={"verdict": "confirmed"})
                if item.case_id in accepted and item.verdict == "inconclusive"
                else item
                for item in findings
            ]
        _add_new(findings, found)
        dropped.extend(lost)
        if status == "read":
            reviewed.append(unit_id)
        elif status == "budget":
            if ctx.stop_event is not None and ctx.stop_event.is_set():
                review_stop = "owner"
            elif review_stop != "owner":
                review_stop = "budget"
        elif status.startswith("skipped:"):
            reviewed.append(unit_id)
            reason = status.split(":", 1)[1].strip() or "unparsed"
            unit = pending_by_id.get(unit_id)
            if unit is not None:
                for path in unit.paths:
                    review_skips[path] = reason
        state = ctx.stamp(
            state.model_copy(
                update={
                    "findings": findings,
                    "dropped": dropped,
                    "reviewed_units": reviewed,
                    "review_skips": review_skips,
                    "review_stop": review_stop,
                    "cleared_keys": cleared_keys,
                    "review_partial": dict(partial),
                    "review_rounds": dict(rounds),
                }
            )
        )
        if ctx.store is not None:
            ctx.store.save("d4", state, complete=False)
        ctx.note_progress(units_done=len(reviewed), model_calls=ctx.model_calls)
    return ctx.stamp(
        state.model_copy(
            update={
                "findings": findings,
                "dropped": dropped,
                "reviewed_units": reviewed,
                "review_skips": review_skips,
                "review_stop": review_stop,
                "cleared_keys": cleared_keys,
                "review_partial": dict(partial),
                "review_rounds": dict(rounds),
            }
        )
    )


def _add_new(findings: list[Finding], new: list[Finding]) -> list[tuple[str, int, str]]:
    """Append findings for lines not yet recorded, each with its own case id."""

    present = {(item.file, item.line, item.rule_id) for item in findings}
    taken = {item.case_id for item in findings if item.case_id}
    added: list[tuple[str, int, str]] = []
    for item in new:
        key = (item.file, item.line, item.rule_id)
        if key in present:
            continue
        if item.case_id in taken:
            item = item.model_copy(update={"case_id": free_case_id(item, taken)})
        taken.add(item.case_id)
        findings.append(item)
        present.add(key)
        added.append(key)
    return added


def bind_assessment(
    state: RunState,
) -> tuple[list[Finding], list[DroppedFinding]]:
    """Keep a model finding when its file is still in scope and its line still exists."""

    if state.scope is None:
        raise UsageError("scope is missing")
    scope_files = {item.path for item in state.scope.files}
    repo = Path(state.repo)
    kept: list[Finding] = []
    dropped: list[DroppedFinding] = []
    for finding in state.findings:
        if finding.origin != "assessment":
            kept.append(finding)
            continue
        if finding.file not in scope_files:
            dropped.append(_drop(finding, "unbound"))
            continue
        snippet = source_line(repo, finding.file, finding.line)
        if snippet is None:
            dropped.append(_drop(finding, "line_out_of_range"))
            continue
        kept.append(finding.model_copy(update={"snippet": snippet}))
    return kept, dropped


def run_d6(state: RunState, ctx: StageContext) -> RunState:
    """Refute open rows, then look for gaps the detectors cannot see.

    Both passes wait until every review path was read. A live secret and a
    specimen are not sent to the critic.
    """

    if not state.review_paths:
        return ctx.stamp(state)
    if set(state.review_paths) != set(_successfully_read(state)):
        return ctx.stamp(
            state.model_copy(update={"refute_status": "not_started", "miss_status": "not_started"})
        )
    if ctx.config.verify in {"auto", "on"}:
        # Second-layer verifier runs after reachability and clustering in D8/report.
        state = state.model_copy(update={"refute_status": "finished"})
    elif state.refute_status != "finished":
        state = _refute_open(state, ctx, None)
        if state.refute_status != "finished":
            return ctx.stamp(state.model_copy(update={"miss_status": "not_started"}))
    state = _miss_clean(state, ctx)
    if state.miss_status == "finished":
        state = state.model_copy(update={"refute_done": [], "miss_done": []})
    return ctx.stamp(state)


def _save_d6(ctx: StageContext, state: RunState) -> None:
    if ctx.store is not None:
        ctx.store.save("d6", state, complete=False)


def _map_work(ctx: StageContext, items: list, worker):
    """Yield each worker result as it finishes. A stop or a full budget starts no further item."""

    if not items:
        return
    workers = max(1, min(ctx.config.budgets.workers, len(items)))
    remaining = iter(items)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        in_flight = {}

        def submit_next() -> bool:
            if ctx.should_stop():
                return False
            try:
                item = next(remaining)
            except StopIteration:
                return False
            in_flight[pool.submit(worker, item)] = item
            return True

        for _ in range(workers):
            if not submit_next():
                break
        while in_flight:
            finished, _pending = wait(set(in_flight), return_when=FIRST_COMPLETED)
            for future in finished:
                in_flight.pop(future, None)
                yield future.result()
                submit_next()


def _review_unit(
    repo: Path,
    unit: WorkUnit,
    ctx: StageContext,
    carried: list[Finding],
    known_rows: list[Finding],
    run_id: str,
) -> tuple[str, list[Finding], list[DroppedFinding], list[str], list[str], str]:
    excerpts = _excerpts(repo, unit.paths, ctx.config.budgets.max_excerpt_bytes)
    if not excerpts:
        return unit.unit_id, [], [], [], [], "skipped:no excerpt"
    # Rounds an earlier invocation finished; their findings are already saved.
    start = getattr(ctx._local, "rounds", 0)
    if start:
        found, lost, cleared, confirmed, status = [], [], [], [], "read"
    else:
        found, lost, cleared, confirmed, status = _one_review(
            repo, unit, ctx, carried, known_rows, run_id
        )
    if status != "read" and status != "budget":
        found, lost, cleared, confirmed, status = _one_review(
            repo, unit, ctx, carried, known_rows, run_id
        )
    if status == "read":
        budgets = ctx.config.budgets
        sections, unread = _later_sections(repo, unit.paths, budgets.max_excerpt_bytes, budgets.max_sections_per_file)
        for number, (text, starts) in enumerate(sections, start=1):
            if number < start:
                continue
            more, gone, clear, confirm, later = _one_review(repo, unit, ctx, carried, known_rows, run_id, text)
            if later in {"unparsed", "failed"}:
                more, gone, clear, confirm, later = _one_review(repo, unit, ctx, carried, known_rows, run_id, text)
            if later == "budget":
                # Leave the unit open so a resume reads the rest of these files.
                ctx._local.rounds = number
                return unit.unit_id, found, lost, cleared, confirmed, "budget"
            if later != "read":
                for path, first in starts.items():
                    unread[path] = min(first, unread.get(path, first))
                continue
            found, lost, cleared, confirmed = [*found, *more], [*lost, *gone], [*cleared, *clear], [*confirmed, *confirm]
        ctx._local.partial = unread
        return unit.unit_id, found, lost, cleared, confirmed, status
    if status == "budget":
        return unit.unit_id, found, lost, cleared, confirmed, "budget"
    if status == "unparsed":
        reason = "unparsed"
    else:
        failure = getattr(ctx._local, "failure", "")
        reason = f"call failed: {failure}" if isinstance(failure, str) and failure else "call failed"
    return unit.unit_id, [], [], [], [], f"skipped:{reason}"


def retryable_skip(reason: str) -> bool:
    """A skip a later resume should try again. A file with no readable excerpt is not."""

    return reason == "unparsed" or reason.startswith("call failed")


def retryable_units(state: RunState) -> list[str]:
    """Unit ids that were skipped for a failed call or an unusable reply."""

    reviewed = set(state.reviewed_units)
    return [
        unit.unit_id
        for unit in state.units
        if unit.unit_id in reviewed
        and any(retryable_skip(state.review_skips.get(path, "")) for path in unit.paths)
    ]


def _one_review(
    repo: Path,
    unit: WorkUnit,
    ctx: StageContext,
    carried: list[Finding],
    known_rows: list[Finding],
    run_id: str,
    excerpts: str | None = None,
) -> tuple[list[Finding], list[DroppedFinding], list[str], list[str], str]:
    found: list[Finding] = []
    lost: list[DroppedFinding] = []
    if ctx.should_stop():
        return found, lost, [], [], "budget"
    if excerpts is None:
        excerpts = _excerpts(repo, unit.paths, ctx.config.budgets.max_excerpt_bytes)
    user = _review_prompt(repo, unit, ctx, carried, known_rows, excerpts)
    raw = ctx.complete(_system_prompt(repo), user)
    _store_reply(ctx, repo, run_id, raw if raw is not None else "(no reply)")
    if raw is None:
        if getattr(ctx._local, "refused", False) or ctx.budget_exhausted:
            return found, lost, [], [], "budget"
        return found, lost, [], [], "failed"
    parsed = _read_review(raw)
    if parsed is None:
        return found, lost, [], [], "unparsed"
    observations, clears, confirms = parsed
    for item in observations:
        finding = _observation_to_finding(repo, unit, item)
        if finding is None:
            lost.append(
                DroppedFinding(
                    rule_id="assessment-review",
                    file=unit.paths[0],
                    line=1,
                    reason="line_out_of_range",
                )
            )
            continue
        found.append(finding)
    cleared = _cleared_ids(repo, unit, carried, clears, clearing=True)
    confirmed = _cleared_ids(repo, unit, carried, confirms)
    return found, lost, cleared, confirmed, "read"


_CLOSE_REASONS = frozenset(
    {
        "mentioned",
        "fixture",
        "instructional",
        "document",
        "not_a_sink",
        "bound_parameter",
        "fixed_clause",
    }
)


def _successfully_read(state: RunState) -> list[str]:
    reviewed = set(state.reviewed_units)
    skipped = set(state.review_skips)
    listed = set(state.review_paths)
    seen: list[str] = []
    for unit in state.units:
        if unit.unit_id not in reviewed:
            continue
        for path in unit.paths:
            if path in listed and path not in skipped and path not in seen:
                seen.append(path)
    return seen


def _refute_open(state: RunState, ctx: StageContext, only: set[tuple[str, int, str]] | None) -> RunState:
    """One critic call per eligible row. A close sticks only when the evidence bar agrees."""

    repo = Path(state.repo)
    findings = list(state.findings)
    dropped = list(state.dropped)
    done = dict.fromkeys(state.refute_done)

    def snapshot(status: str) -> RunState:
        return _stamped(ctx, findings, dropped, state.model_copy(update={"refute_done": list(done)}), refute=status)

    for finding in list(findings):
        key = (finding.file, finding.line, finding.rule_id)
        mark = "|".join(map(str, key))
        if only is not None and key not in only:
            continue
        if mark in done or not _refutable(finding):
            continue
        if ctx.should_stop():
            return snapshot("stopped")
        raw = ctx.complete(_system_prompt(repo), _refute_prompt(finding, repo=repo))
        _store_reply(ctx, repo, state.run_id, raw if raw is not None else "(no reply)")
        if raw is None:
            if getattr(ctx._local, "refused", False) or ctx.budget_exhausted or ctx.should_stop():
                return snapshot("stopped")
            continue
        if only is None and len(done) % 10 == 9:
            _save_d6(ctx, snapshot("stopped").model_copy(update={"miss_status": "not_started"}))
        done[mark] = None
        decision = _read_refute(raw)
        if decision is None or decision[0] != "close":
            continue
        _action, reason, span = decision
        if not _agrees(repo, finding, reason, span):
            continue
        findings = [item for item in findings if (item.file, item.line, item.rule_id) != key]
        dropped.append(DroppedFinding(rule_id=finding.rule_id, file=finding.file, line=finding.line, reason=reason))
    return snapshot("finished")


def _blocks_miss(finding: Finding) -> bool:
    """True when a finding should keep the file out of the miss pass.

    Secrets and hygiene rows alone should not skip authz/miss review. Other
    open rows mark the file dirty unless it serves a request path.
    """

    if finding.verdict == "hygiene":
        return False
    if finding.control_family == "secrets":
        return False
    return True


def _has_access_gap(finding: Finding) -> bool:
    return is_access_finding(finding) or finding.control_family in {"access-control", "authentication"}


def _handler_files(state: RunState, ctx: StageContext) -> set[str]:
    """Files on a request path. An unrelated gap there does not rule out an access gap."""

    if state.scope is None:
        return set()
    return _open_handler_files(Path(state.repo), state.scope, state.findings, ctx.config.scope)


def _open_handler_files(repo: Path, scope, findings: list[Finding], scope_config) -> set[str]:
    result = _analyze_access(repo, [f.path for f in scope.files], scope_config)
    files = {file for file, _line, _name in result.reach} | {c.entry.file for c in result.checked}
    return files - {f.file for f in findings if _has_access_gap(f)}


def miss_paths(repo: Path, scope, paths: list[str], findings: list[Finding], scope_config) -> list[str]:
    """Product files the miss pass reads."""

    blocked = {finding.file for finding in findings if _blocks_miss(finding)}
    if blocked and scope is not None:
        blocked -= _open_handler_files(repo, scope, findings, scope_config)
    return [path for path in paths if path_role(path) == "product" and path not in blocked]


def _miss_clean(state: RunState, ctx: StageContext) -> RunState:
    """One pass over product files that are still open for missed-control review."""

    repo = Path(state.repo)
    seen = set(state.miss_done)
    clean = [p for p in miss_paths(repo, state.scope, _successfully_read(state), state.findings, ctx.config.scope)
             if p not in seen]
    if not clean and not seen:
        return state.model_copy(update={"miss_status": "finished"})
    findings = list(state.findings)
    dropped = list(state.dropped)
    added: list[tuple[str, int, str]] = []
    covered = list(state.miss_done)

    def snapshot(status: str) -> RunState:
        return _stamped(ctx, findings, dropped, state.model_copy(update={"miss_done": list(covered)}), miss=status)

    per_unit = max(1, ctx.config.budgets.max_files_per_unit)
    for start in range(0, len(clean), per_unit):
        if ctx.should_stop():
            return snapshot("stopped")
        chunk = clean[start : start + per_unit]
        unit = WorkUnit(
            unit_id=f"miss{start}",
            control_family="review",
            title="Missed controls",
            paths=chunk,
        )
        raw = ctx.complete(_system_prompt(repo), _miss_prompt(repo, chunk, ctx.config.budgets.max_excerpt_bytes))
        _store_reply(ctx, repo, state.run_id, raw if raw is not None else "(no reply)")
        if raw is None:
            if getattr(ctx._local, "refused", False) or ctx.budget_exhausted or ctx.should_stop():
                return snapshot("stopped")
            continue
        parsed = _read_review(raw)
        covered.extend(chunk)
        if parsed is not None:
            observations, _clears, _confirms = parsed
            new = [f for f in (_observation_to_finding(repo, unit, item) for item in observations) if f is not None]
            added.extend(_add_new(findings, new))
        if (start // per_unit) % 10 == 9:
            _save_d6(ctx, snapshot("stopped"))
    state = snapshot("finished")
    if ctx.config.verify in {"auto", "on"}:
        return state
    if seen:
        # Findings an earlier, interrupted pass added still need their critic call.
        added += [(f.file, f.line, f.rule_id) for f in findings if f.origin == "assessment" and f.file in seen]
    if not added:
        return state
    judged = _refute_open(state, ctx, set(added))
    if judged.refute_status == "stopped":
        return judged.model_copy(update={"refute_status": "finished", "miss_status": "stopped"})
    return judged.model_copy(update={"miss_status": "finished"})


def _stamped(
    ctx: StageContext,
    findings: list[Finding],
    dropped: list[DroppedFinding],
    state: RunState,
    *,
    refute: str = "",
    miss: str = "",
) -> RunState:
    update: dict[str, object] = {"findings": findings, "dropped": dropped}
    if refute:
        update["refute_status"] = refute
    if miss:
        update["miss_status"] = miss
    return ctx.stamp(state.model_copy(update=update))


def _refutable(finding: Finding) -> bool:
    if finding.rule_id == "dependency-vulnerable":
        return False
    if finding.rule_id == "hardcoded-secret":
        # Live credential shapes stay closed to the critic. Fixture/instructional
        # assignments can be evidence-gated closed to cut secret false positives.
        return not live_secret(finding.snippet or "")
    if path_role(finding.file) == "specimen":
        return False
    return True


def _refute_prompt(finding: Finding, repo: Path | None = None) -> str:
    return load_prompt("assess-refute", repo=repo).render_user(
        case_id=finding.case_id,
        rule_id=finding.rule_id,
        file=finding.file,
        line=finding.line,
        role=finding.role or path_role(finding.file),
        snippet=finding.snippet,
    )


def _miss_prompt(repo: Path, paths: list[str], max_bytes: int) -> str:
    excerpts = _excerpts(repo, paths, max_bytes)
    return load_prompt("assess-miss", repo=repo).render_user(excerpts=excerpts)


def _read_refute(raw: str | None) -> tuple[str, str, str] | None:
    if raw is None or not str(raw).strip():
        return None
    try:
        data = _parse_json_object(raw)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    if data.get("keep") is True:
        return ("keep", "", "")
    reason = str(data.get("close") or "").strip()
    span = str(data.get("span") or "")
    if reason:
        return ("close", reason, span)
    return None


def _agrees(repo: Path, finding: Finding, reason: str, span: str) -> bool:
    """The critic's close is kept only when the evidence bar names the same reason."""

    if reason not in _CLOSE_REASONS or not span.strip():
        return False
    raw = _raw_line(repo, finding.file, finding.line)
    if raw is None or span not in raw:
        return False
    if reason == "document":
        return is_document(finding.file) and finding.rule_id != "hardcoded-secret"
    if reason == "fixture":
        return finding.rule_id == "hardcoded-secret" and not live_secret(raw) and (
            fixture_secret(span) or protocol_label(span)
        )
    if reason == "instructional":
        return (
            finding.rule_id == "hardcoded-secret"
            and not live_secret(raw)
            and instructional_secret(span)
        )
    if reason == "mentioned":
        from silentblue.detectors import _mention_table

        patterns = _mention_table().get(finding.rule_id, ())
        text = _raw_text(repo, finding.file)
        if not patterns or text is None:
            return False
        masks = literal_masks(text)
        if finding.line < 1 or finding.line > len(masks):
            return False
        return quote_only(raw, masks[finding.line - 1], patterns)
    text = _raw_text(repo, finding.file)
    if text is None:
        return False
    for cluster in sql_clusters(finding.file, text):
        lines = {cluster.line, *cluster.also_at}
        if finding.line in lines and cluster.status == "closed" and cluster.reason == reason:
            return True
    return False


def _raw_line(repo: Path, relative: str, line: int) -> str | None:
    path = repo / relative
    if not is_within(repo, path) or is_reparse_point(path):
        return None
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for number, content in enumerate(handle, start=1):
                if number != line:
                    continue
                if "\0" in content:
                    return None
                return content.rstrip("\n\r")
    except OSError:
        return None
    return None


def _raw_text(repo: Path, relative: str) -> str | None:
    path = repo / relative
    if not is_within(repo, path) or is_reparse_point(path):
        return None
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _state_dir(ctx: StageContext) -> Path:
    directory = getattr(ctx, "state_dir", None)
    if isinstance(directory, Path):
        return directory
    return Path.home() / ".silentblue" / "state"


def _carried_findings(
    repo: Path,
    dirname: str,
    state: RunState,
    *,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> list[Finding]:
    from silentblue.workspace import report_dir_for

    if state.fresh:
        return []
    try:
        path = report_dir_for(repo, dirname, output_dir=output_dir, cwd=cwd) / "findings.json"
    except UsageError:
        return []
    if is_reparse_point(path) or not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        rows = payload.get("findings", [])
    except (OSError, json.JSONDecodeError, AttributeError):
        return []
    if not isinstance(payload, dict) or not isinstance(rows, list):
        return []
    saved_version = str(payload.get("version") or "")
    if saved_version and state.tool_version and saved_version != state.tool_version:
        return []
    saved_digest = str(payload.get("ruleset_digest") or "")
    if saved_digest and state.ruleset_digest and saved_digest != state.ruleset_digest:
        return []
    scope_files = (
        {item.path.replace("\\", "/") for item in state.scope.files}
        if state.scope is not None
        else None
    )
    active_reqs = active_requirement_files(repo, state.scope) if state.scope is not None else None
    carried: list[Finding] = []
    for row in rows:
        if not isinstance(row, dict) or row.get("origin") != "assessment":
            continue
        try:
            finding = Finding.model_validate(row)
        except (ValidationError, ValueError):
            continue
        if not CASE_ID.fullmatch(finding.case_id or ""):
            continue
        portable = finding.file.replace("\\", "/")
        if scope_files is not None and portable not in scope_files:
            continue
        if is_inactive_manifest(portable, active_reqs):
            continue
        current = source_line(repo, portable, finding.line)
        if current is None:
            continue
        if finding.snippet.strip() and redact(current.strip()) != finding.snippet.strip():
            continue
        carried.append(finding)
    return carried


def _known_rows(state: RunState, ctx: StageContext) -> list[Finding]:
    from silentblue.detectors import detect

    rows: list[Finding] = []
    if state.scope is not None:
        detected, _dropped = detect(Path(state.repo), state.scope)
        rows.extend(detected)
    if state.fresh:
        return rows
    scope_files = (
        {item.path.replace("\\", "/") for item in state.scope.files}
        if state.scope is not None
        else None
    )
    active_reqs = (
        active_requirement_files(Path(state.repo), state.scope)
        if state.scope is not None
        else None
    )
    for finding in _carried_report_rows(
        Path(state.repo),
        ctx.config.output.dirname,
        output_dir=getattr(ctx, "output_dir", None),
        cwd=getattr(ctx, "cwd", None),
    ):
        if finding.rule_id != "dependency-vulnerable":
            continue
        portable = finding.file.replace("\\", "/")
        if scope_files is not None and portable not in scope_files:
            continue
        if is_inactive_manifest(portable, active_reqs):
            continue
        rows.append(finding)
    return rows


def _carried_report_rows(
    repo: Path,
    dirname: str,
    *,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> list[Finding]:
    from silentblue.workspace import report_dir_for

    try:
        path = report_dir_for(repo, dirname, output_dir=output_dir, cwd=cwd) / "findings.json"
    except UsageError:
        return []
    if is_reparse_point(path) or not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        rows = payload.get("findings", [])
    except (OSError, json.JSONDecodeError, AttributeError):
        return []
    found: list[Finding] = []
    if not isinstance(rows, list):
        return []
    for row in rows:
        if not isinstance(row, dict):
            continue
        try:
            found.append(Finding.model_validate(row))
        except (ValidationError, ValueError):
            continue
    return found


def _review_prompt(
    repo: Path,
    unit: WorkUnit,
    ctx: StageContext,
    carried: list[Finding],
    known_rows: list[Finding],
    excerpts: str,
) -> str:
    open_cases = [
        item
        for item in carried
        if item.file in unit.paths and CASE_ID.fullmatch(item.case_id or "")
    ]
    case_lines = [
        (
            f"- {item.case_id} {item.file}:{item.line} verdict {item.verdict} "
            f"category {item.category or item.control_family}: {item.description}"
        )
        for item in open_cases
    ]
    recorded = [
        f"- {item.rule_id} {item.file}:{item.line} {item.title}"
        for item in known_rows
        if item.file in unit.paths and item.verdict != "inconclusive"
    ][:12]
    graph_text = ctx.graph.summary(unit.paths) if ctx.graph_ready else "(none)"
    return load_prompt("assess-review", repo=repo).render_user(
        threat_card=_threat_card(
            repo,
            _state_dir(ctx),
            output_dir=getattr(ctx, "output_dir", None),
            cwd=getattr(ctx, "cwd", None),
        ),
        case_lines="\n".join(case_lines) or "(none)",
        recorded="\n".join(recorded) or "(none)",
        graph_text=graph_text,
        excerpts=excerpts,
    )


def _threat_card(
    repo: Path,
    state_dir: Path,
    *,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> str:
    from silentblue.threat import threat_status

    model, status = threat_status(repo, state_dir, None, output_dir=output_dir, cwd=cwd)
    if model is None or status != "accepted":
        return "No accepted threat model."
    lines = ["Accepted threat model."]
    for asset in model.assets[:12]:
        files = ", ".join(asset.files) or "none"
        lines.append(
            f"Asset: {asset.name}. Expected control: {asset.expected_control}. Files: {files}"
        )
    for boundary in model.boundaries[:8]:
        lines.append(
            f"Boundary: {boundary.name}. Expected control: {boundary.expected_control}."
        )
    lines.extend(model.access_lines())
    for assumption in model.assumptions[:8]:
        lines.append(f"Assumption: {assumption}")
    return "\n".join(lines)


def _store_reply(ctx: StageContext, repo: Path, run_id: str, text: str) -> None:
    with ctx._lock:
        index = getattr(ctx, "reply_index", 0) + 1
        ctx.reply_index = index
    save_reply(_state_dir(ctx), repo, run_id, index, text)


def _read_review(raw: str | None) -> tuple[list[dict], list[dict], list[dict]] | None:
    if raw is None or not str(raw).strip():
        return None
    try:
        data = _parse_json_object(raw)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    clears = [item for item in data.get("cleared") or [] if isinstance(item, dict)]
    confirms = [item for item in data.get("confirmed") or [] if isinstance(item, dict)]
    items = None
    for key in ("observations", "gaps", "findings", "candidates", "issues", "results"):
        if isinstance(data.get(key), list):
            items = data[key]
            break
    if items is None and _has_citation(data):
        items = [data]
    observations = []
    for item in items or []:
        if isinstance(item, dict):
            normalized = _normalize_observation(item)
            if normalized is not None:
                observations.append(normalized)
    return observations, clears, confirms


def _has_citation(item: dict) -> bool:
    file_name = ""
    for key in ("file", "path", "filepath", "file_path", "filename"):
        if item.get(key):
            file_name = str(item[key])
            break
    return bool(file_name) and _as_line(item.get("line") or item.get("line_number")) is not None


def _normalize_observation(item: dict) -> dict | None:
    normalized = _normalize_gap(item)
    relative = str(normalized.get("file") or "").replace("\\", "/").strip()
    line = normalized.get("line")
    if not relative or not isinstance(line, int) or line < 1:
        return None
    impact = str(
        normalized.get("impact")
        or normalized.get("description")
        or ""
    ).strip()
    recommendation = str(
        normalized.get("recommendation") or normalized.get("remediation") or ""
    ).strip()
    category = str(
        normalized.get("category")
        or normalized.get("control_family")
        or normalized.get("playbook")
        or "observation"
    ).strip()
    if not impact:
        impact = "Cited control gap"
    return {
        "file": relative,
        "line": line,
        "category": category[:80],
        "impact": impact[:800],
        "recommendation": recommendation[:4000],
        "severity": normalized.get("severity") or "medium",
        "confidence": normalized.get("confidence", 0.5),
        "title": specific_title(
            str(normalized.get("title") or ""),
            rule_id=f"assessment-{category[:40]}",
            file=relative,
            description=impact,
        ),
    }


_SECRET_OBSERVATION = re.compile(
    r"(?i)secret|api[_ -]?key|apikey|credential|hardcoded|password|token|webhook|url|endpoint"
)


def _placeholder_secret_observation(category: str, title: str, snippet: str) -> bool:
    """A model row that cites only a stand-in credential is not a finding."""

    if not placeholder_credential(snippet):
        return False
    return _SECRET_OBSERVATION.search(f"{category} {title}") is not None


def _observation_to_finding(repo: Path, unit: WorkUnit, item: dict) -> Finding | None:
    relative = item["file"]
    if relative not in unit.paths:
        return None
    raw = source_line(repo, relative, item["line"], redact_line=False)
    if raw is None:
        return None
    snippet = redact(raw)[:240]
    category = item["category"] or "observation"
    if _placeholder_secret_observation(category, str(item.get("title") or ""), raw):
        return None
    playbook = _match_playbook(category)
    family = playbook or category
    slug = re.sub(r"[^a-z0-9]+", "-", category.lower()).strip("-") or "observation"
    rule_id = f"assessment-{slug[:40]}"
    if playbook == "access-control" and rule_id in _MODEL_ACCESS_RULES:
        # Those ids belong to the access review, which ties each one to a request path.
        rule_id = "assessment-access-control"
    severity: Severity = item["severity"] if item["severity"] in {"critical", "high", "medium", "low", "info"} else "medium"
    confidence = item["confidence"] if isinstance(item["confidence"], (int, float)) and 0 <= item["confidence"] <= 1 else 0.5
    recommendation = item["recommendation"]
    matched = playbook_for(playbook) if playbook else None
    if not recommendation and matched is not None:
        recommendation = matched.remediation
    if not recommendation:
        recommendation = "Review this line and add the missing control."
    return Finding(
        case_id=case_id_for(relative, item["line"], rule_id),
        rule_id=rule_id,
        control_family=family[:80],
        severity=severity,
        title=item["title"],
        file=relative,
        line=item["line"],
        description=redact(item["impact"])[:800],
        remediation=redact(recommendation)[:4000],
        snippet=snippet,
        confidence=float(confidence),
        origin="assessment",
        playbook=playbook,
        category=category,
        verdict="confirmed",
    )


def _cleared_ids(repo: Path, unit: WorkUnit, carried: list[Finding], clears: list[dict], *, clearing: bool = False) -> list[str]:
    by_id = {item.case_id: item for item in carried if item.case_id}
    chosen: list[str] = []
    for item in clears:
        case_id = str(item.get("case_id") or "")
        finding = by_id.get(case_id)
        if finding is None:
            continue
        relative = str(item.get("file") or item.get("path") or "").replace("\\", "/")
        line = _as_line(item.get("line"))
        if not relative or not isinstance(line, int):
            continue
        if source_line(repo, relative, line) is None:
            continue
        if clearing and is_access_finding(finding) and not cites_control(repo, finding, relative, line):
            continue
        chosen.append(case_id)
    return chosen


def _match_playbook(category: str) -> str:
    text = category.lower().replace("_", "-").replace(" ", "-")
    if text in PLAYBOOKS:
        return text
    if _ACCESS_ALIAS.search(text):
        return "access-control"
    for playbook_id in PLAYBOOKS:
        if playbook_id in text:
            return playbook_id
    return ""


_ACCESS_ALIAS = re.compile(
    r"idor|bola|bfla|authori[sz]|authz|authn?-?bypass|missing-auth|unauthenticated|broken-access|"
    r"privilege|insecure-direct|object-level|function-level|ownership|tenant|cross-user|"
    r"data-exposure|data-leak|information-(?:exposure|disclosure|leak)|sensitive-data|privacy"
)


def source_line(
    repo: Path,
    relative: str,
    line: int,
    max_chars: int = 240,
    *,
    redact_line: bool = True,
) -> str | None:
    """Read one in-scope line. Links that leave the repository are refused."""

    path = repo / relative
    if not is_within(repo, path) or is_reparse_point(path):
        return None
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for number, content in enumerate(handle, start=1):
                if "\0" in content:
                    return None
                if number == line:
                    text = content.rstrip("\n")
                    if redact_line:
                        text = redact(text)
                    return text[:max_chars]
    except OSError:
        return None
    return None


def _ask(ctx: StageContext, user: str, model: type[BaseModel]) -> BaseModel | None:
    raw = ctx.complete(_SYSTEM, user)
    parsed = _validate(raw, model)
    if parsed is not None or raw is None:
        return parsed
    retry = ctx.complete(
        _SYSTEM,
        f"{user}\n\n{load_prompt('json-retry').user}",
    )
    parsed = _validate(retry, model)
    if parsed is None and retry is not None:
        ctx.degraded = True
    return parsed


def _miss_reason(ctx: StageContext) -> str:
    """Why one review produced no object. A refused call is the budget."""

    if getattr(ctx._local, "refused", False) or ctx.budget_exhausted:
        return "budget"
    failure = getattr(ctx._local, "failure", "")
    if isinstance(failure, str) and failure:
        return failure
    return "unparseable"


def _validate(raw: str | None, model: type[BaseModel]) -> BaseModel | None:
    if raw is None:
        return None
    try:
        payload = _coerce(model, _parse_json_object(raw))
    except (ValueError, json.JSONDecodeError):
        return None
    try:
        return model.model_validate(payload)
    except ValidationError:
        if model is not _GapList or not isinstance(payload.get("gaps"), list):
            return None
        kept: list[_GapDraft] = []
        for item in payload["gaps"]:
            if not isinstance(item, dict):
                continue
            try:
                kept.append(_GapDraft.model_validate(item))
            except ValidationError:
                continue
        if not kept:
            return None
        return _GapList(gaps=kept)


def _parse_json_object(text: str) -> dict:
    """Read the last JSON object in a reply. A fenced block is preferred."""

    fenced = re.findall(r"```(?:json)?\s*([\s\S]*?)```", text, flags=re.IGNORECASE)
    candidates = [block for block in reversed(fenced) if block.strip()]
    candidates.append(text)
    last_error: Exception = ValueError("no json object")
    for candidate in candidates:
        for blob in reversed(_objects_in(candidate)):
            for attempt in (blob, _strip_trailing_commas(blob)):
                try:
                    data = json.loads(attempt)
                except json.JSONDecodeError as exc:
                    last_error = exc
                    continue
                if isinstance(data, dict):
                    return data
                if isinstance(data, list):
                    return {"gaps": data, "objectives": data}
    raise last_error


def _objects_in(text: str) -> list[str]:
    found: list[str] = []
    index = 0
    while index < len(text):
        if text[index] != "{":
            index += 1
            continue
        end = _match_brace(text, index)
        if end is None:
            index += 1
            continue
        found.append(text[index:end])
        index = end
    return found


def _match_brace(text: str, start: int) -> int | None:
    depth = 0
    quoted = False
    escape = False
    for index in range(start, len(text)):
        char = text[index]
        if quoted:
            if escape:
                escape = False
            elif char == "\\":
                escape = True
            elif char == '"':
                quoted = False
            continue
        if char == '"':
            quoted = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index + 1
    return None


def _strip_trailing_commas(text: str) -> str:
    return re.sub(r",\s*([}\]])", r"\1", text)


def _coerce(model: type[BaseModel], payload: dict) -> dict:
    data = dict(payload)
    if model is _GapList:
        gaps = data.get("gaps")
        if not isinstance(gaps, list):
            for key in ("findings", "candidates", "issues", "results"):
                if isinstance(data.get(key), list):
                    gaps = data[key]
                    break
        if isinstance(gaps, list):
            data["gaps"] = [_normalize_gap(item) for item in gaps if isinstance(item, dict)]
    elif model is _ObjectiveList:
        objectives = data.get("objectives")
        if not isinstance(objectives, list):
            for key in ("controls", "items", "results"):
                if isinstance(data.get(key), list):
                    objectives = data[key]
                    break
        if isinstance(objectives, list):
            data["objectives"] = objectives
    elif model is _ReviewDraft:
        if "verdict" not in data and isinstance(data.get("decision"), str):
            data["verdict"] = data["decision"]
    return data


def _normalize_gap(item: dict) -> dict:
    names = {
        "file": ("file", "path", "filepath", "file_path", "filename"),
        "line": ("line", "line_number", "lineno", "line_no"),
        "control_family": ("control_family", "family"),
        "playbook": ("playbook", "playbook_id"),
        "title": ("title", "name"),
        "description": ("description", "detail", "details", "evidence"),
        "remediation": ("remediation", "repair", "fix"),
        "severity": ("severity", "level"),
        "confidence": ("confidence",),
    }
    out = dict(item)
    for target, keys in names.items():
        if out.get(target) not in (None, ""):
            continue
        for key in keys:
            if item.get(key) not in (None, ""):
                out[target] = item[key]
                break
    if "line" in out:
        out["line"] = _as_line(out["line"])
    if not str(out.get("description") or "").strip():
        out["description"] = str(out.get("title") or "control gap")
    if not str(out.get("title") or "").strip():
        out["title"] = str(out.get("playbook") or out.get("control_family") or "control gap")
    return out


def _as_line(value: object) -> object:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        match = re.search(r"\d+", value)
        if match is not None:
            return int(match.group())
    return value


def _unit_playbooks(unit: WorkUnit) -> list[Playbook]:
    if unit.control_family == _REVIEW:
        return [PLAYBOOKS[name] for name in sorted(PLAYBOOKS)]
    playbook = playbook_for(unit.control_family)
    return [playbook] if playbook is not None else []


def _preferred_units(
    ordered: list[str],
    known: set[str],
    max_units: int,
    per_unit: int,
) -> list[WorkUnit]:
    pending = [path for path in ordered if path in known]
    units: list[WorkUnit] = []
    for start in range(0, len(pending), per_unit):
        if len(units) >= max_units:
            break
        units.append(
            WorkUnit(
                unit_id=f"p{len(units) + 1}",
                control_family=_REVIEW,
                title="Boundary review",
                rationale="Read files named by the accepted threat model, then files that already have a gap.",
                paths=pending[start : start + per_unit],
            )
        )
    return units


def _ranked_source(files: list[str]) -> list[str]:
    chosen = [path for path in files if is_review_path(path)]

    def key(path: str) -> tuple[int, str]:
        low = path.lower()
        return (0 if any(word in low for word in _PRIORITY_WORDS) else 1, low)

    return sorted(chosen, key=key)


def _source_chunks(files: list[str], covered: set[str], room: int, per_unit: int) -> list[list[str]]:
    if room <= 0 or per_unit <= 0:
        return []
    pending = [path for path in _ranked_source(files) if path not in covered]
    chunks: list[list[str]] = []
    for start in range(0, len(pending), per_unit):
        if len(chunks) >= room:
            break
        chunks.append(pending[start : start + per_unit])
    return chunks


def _resolve_paths(hinted: list[str], known: set[str], files: list[str], cap: int) -> list[str]:
    chosen: list[str] = []
    for hint in hinted:
        normalized = hint.replace("\\", "/").lstrip("/")
        if normalized in known and normalized not in chosen:
            chosen.append(normalized)
            continue
        prefix = normalized.rstrip("/") + "/"
        for path in files:
            if path.startswith(prefix) and path not in chosen:
                chosen.append(path)
    if not chosen:
        chosen = list(files)
    return chosen[:cap]


def _excerpts(repo: Path, paths: list[str], max_bytes: int) -> str:
    blocks: list[str] = []
    for relative in paths:
        block = _numbered(repo, relative, max_bytes)
        if block:
            blocks.append(block)
    return "\n\n".join(blocks)


_OVERLAP_LINES = 15


def _section_spans(raw: bytes, max_bytes: int, limit: int) -> tuple[list[tuple[int, int]], int]:
    """Line spans after the first excerpt, and the first line left unread (0 if none)."""

    if len(raw) <= max_bytes:
        return [], 0
    lines = raw.decode("utf-8", errors="replace").splitlines()
    done = raw[:max_bytes].count(b"\n")  # whole lines inside the first excerpt
    if done == 0:
        return [], 1
    spans: list[tuple[int, int]] = []
    while done < len(lines) and len(spans) < limit - 1:
        start = max(1, done + 1 - _OVERLAP_LINES)
        size = sum(len(x.encode()) + 1 for x in lines[start - 1 : done])
        if size > max_bytes // 4:
            start, size = done + 1, 0
        end = done
        while end < len(lines):
            size += len(lines[end].encode()) + 1
            if size > max_bytes and end > done:
                break
            end += 1
        spans.append((start, end))
        done = end
    return spans, (done + 1 if done < len(lines) else 0)


def _later_sections(
    repo: Path, paths: list[str], max_bytes: int, limit: int
) -> tuple[list[tuple[str, dict[str, int]]], dict[str, int]]:
    """Overlapping follow-on excerpts for long files, grouped one round per call."""

    rounds: list[tuple[list[str], dict[str, int]]] = []
    unread: dict[str, int] = {}
    for relative in paths:
        path = repo / relative
        if not is_within(repo, path) or is_reparse_point(path):
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if len(raw) <= max_bytes or b"\0" in raw[:1024]:
            continue
        spans, left = _section_spans(raw, max_bytes, limit)
        if left:
            unread[relative] = left
        lines = raw.decode("utf-8", errors="replace").splitlines()
        for n, (start, end) in enumerate(spans):
            if n == len(rounds):
                rounds.append(([], {}))
            body = "\n".join(f"{i}|{redact(lines[i - 1])[:max_bytes]}" for i in range(start, end + 1))
            rounds[n][0].append(f"## {relative} (continued, lines {start}-{end})\n{body}")
            rounds[n][1][relative] = start
    return [("\n\n".join(blocks), starts) for blocks, starts in rounds], unread


def extra_section_calls(repo: Path, sizes: dict[str, int], paths: list[str], per_unit: int, max_bytes: int, limit: int) -> int:
    """How many follow-on calls long files add to the review."""

    total = 0
    for i in range(0, len(paths), max(1, per_unit)):
        most = 0
        for relative in paths[i : i + max(1, per_unit)]:
            if sizes.get(relative, 0) > max_bytes:
                try:
                    raw = (repo / relative).read_bytes()
                except OSError:
                    continue
                if b"\0" not in raw[:1024]:
                    most = max(most, len(_section_spans(raw, max_bytes, limit)[0]))
        total += most
    return total


def _numbered(repo: Path, relative: str, max_bytes: int) -> str | None:
    path = repo / relative
    if not is_within(repo, path) or is_reparse_point(path):
        return None
    try:
        raw = path.read_bytes()[:max_bytes]
    except OSError:
        return None
    if b"\0" in raw[:1024]:
        return None
    text = redact(raw.decode("utf-8", errors="replace"))
    numbered = "\n".join(f"{index}|{line}" for index, line in enumerate(text.splitlines(), start=1))
    return f"## {relative}\n{numbered}"


def _gap_to_finding(gap: _GapDraft, unit: WorkUnit, playbook: Playbook) -> Finding | None:
    relative = gap.file.replace("\\", "/")
    if relative not in unit.paths or gap.line < 1:
        return None
    if gap.playbook != playbook.playbook_id or gap.control_family != playbook.control_family:
        return None
    severity: Severity = gap.severity if gap.severity in {"critical", "high", "medium", "low", "info"} else "medium"
    confidence = gap.confidence if 0 <= gap.confidence <= 1 else 0.5
    remediation = gap.remediation.strip() or playbook.remediation
    return Finding(
        rule_id=f"assessment-{playbook.playbook_id}",
        control_family=playbook.control_family,
        severity=severity,
        title=specific_title(
            gap.title.strip() or playbook.control_family,
            rule_id=f"assessment-{playbook.playbook_id}",
            file=relative,
            description=gap.description,
        ),
        file=relative,
        line=gap.line,
        description=redact(gap.description.strip())[:800],
        remediation=redact(remediation)[:4000],
        confidence=confidence,
        origin="assessment",
        playbook=playbook.playbook_id,
        verdict="pending",
    )


def _drop(finding: Finding, reason: str) -> DroppedFinding:
    return DroppedFinding(
        rule_id=finding.rule_id,
        file=finding.file,
        line=finding.line,
        reason=reason,
    )
