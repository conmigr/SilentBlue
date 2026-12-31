"""Measure the model work a scan will do, then size the call budget for it.

The plan is built from the same inputs the scan uses: the review list, the
units and long-file sections, unresolved entry points, the files the miss pass
reads, and the findings the verifier would check. Only what the model has yet
to find is assumed, and earlier runs on this machine refine those assumptions.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field, replace
from pathlib import Path

from silentblue import __version__
from silentblue.cost import (
    PRICE_DATE,
    BudgetAdvice,
    SpendEstimate,
    _recommend_workers,
    format_usd,
    price_call,
    rates_for,
    recommend_budget,
    typical_output_tokens,
)
from silentblue.models import AppConfig, FinalReport, Finding, RunState, ScopeResult

_LARGE_RUN = 10_000  # above this, point out the optional dollar ceiling
_CHARS_PER_TOKEN = 3.6  # numbered source lines tokenize denser than prose
_LINE_NUMBER_GROWTH = 1.1
# New model findings per reviewed file until a run here has measured it.
_NEW_PER_FILE = 0.25
_NEW_PER_ACCESS = 0.25
_RETRY_RATE = 0.05
_HOP_RATE = 0.10
_SPLIT_RATE = 0.5  # share of clustered product findings expected to need their own call
_LOAD_FAILURES = ("timeout", "rate limited", "server error")


@dataclass(frozen=True)
class Step:
    name: str
    calls: int
    tokens: int  # input tokens per call
    verify: bool = False
    assumed: bool = False


@dataclass(frozen=True)
class BudgetPlan:
    """The work one command will do and the ceilings that cover it."""

    kind: str  # assess, resume, verify
    steps: tuple[Step, ...]
    provider: str
    model: str
    verify_provider: str
    verify_model: str
    output_per_call: int
    verify_output_per_call: int
    current_calls: int
    current_workers: int
    workers: int
    headroom: int = 0
    spent_calls: int = 0  # calls earlier invocations made; shown only, each resume has its own allowance
    progress: str = ""
    separate_verify: bool = False
    access_candidates: int = 0
    access_share: float = 0.25
    access_later: int = 0
    access_tokens: int = 0
    source_files: int = 0
    review_files: int = 0
    units: int = 0
    per_unit: int = 4
    findings: int = 0
    cost_cap: float | None = None
    basis: str = ""
    review_note: str = ""
    notes: tuple[str, ...] = field(default_factory=tuple)

    # -- sizing
    def access_calls(self, ceiling: int) -> int:
        from silentblue.access_review import reserved_calls

        return reserved_calls(self.access_candidates, ceiling, self.access_share, self.access_later)

    def _calls(self, verify: bool | None = None) -> int:
        return sum(s.calls for s in self.steps if verify is None or s.verify == verify)

    @property
    def expected(self) -> int:
        return self._calls() + self.access_calls(self.recommended)

    @property
    def recommended(self) -> int:
        """The max_calls value that covers this work with headroom."""

        from silentblue.access_review import reserved_calls

        if self.separate_verify:
            need, verify_need = self._calls(False), self._calls(True)
        else:
            need, verify_need = self._calls(), 0
        if self.access_candidates:
            need = max(need, 2)
            if self.access_share >= 0.25:
                need = max(need + self.access_candidates, self.access_candidates + self.access_later)
            else:
                need += reserved_calls(self.access_candidates, need + self.headroom, self.access_share)
        if self._calls() or self.access_calls(need + self.headroom):
            need += self.headroom
        else:
            need = 0
        return max(need, verify_need + self.headroom if verify_need else 0)

    @property
    def short(self) -> bool:
        return self.current_calls < self.recommended

    @property
    def offered_calls(self) -> int:
        return max(self.current_calls, self.recommended)

    @property
    def changes(self) -> bool:
        return self.recommended > 0 and (self.short or self.workers != self.current_workers)

    # -- pricing
    def _fit(self, ceiling: int) -> list[Step]:
        """Steps in run order, cut where the ceiling stops them."""

        room = max(0, ceiling)
        v_room = ceiling
        steps = list(self.steps)
        access = self.access_calls(ceiling)
        if access:
            steps.insert(0, Step("access review", access, self.access_tokens))
        out: list[Step] = []
        for step in steps:
            if self.separate_verify and step.verify:
                take = min(step.calls, v_room)
                v_room -= take
            else:
                take = min(step.calls, room)
                room -= take
            if take:
                out.append(replace(step, calls=take))
        return out

    def estimate(self, ceiling: int | None = None) -> SpendEstimate:
        steps = self._fit(self.current_calls if ceiling is None else ceiling)
        calls = sum(s.calls for s in steps)
        tokens_in = tokens_out = 0
        cost: float | None = 0.0
        known = True
        for verify in (False, True):
            group = [s for s in steps if s.verify == verify]
            if not group:
                continue
            provider, model, per_out = (
                (self.verify_provider, self.verify_model, self.verify_output_per_call)
                if verify else (self.provider, self.model, self.output_per_call)
            )
            rates = rates_for(provider, model)
            for s in group:
                tokens_in += s.tokens * s.calls
                tokens_out += per_out * s.calls
                if rates is None:
                    known, cost = False, None
                elif cost is not None:
                    cost += s.calls * price_call(rates, input_tokens=s.tokens, output_tokens=per_out)
        by = {s.name: s.calls for s in steps}
        verify_calls = sum(s.calls for s in steps if s.verify)
        planned = sum(s.calls for s in self.steps if s.name in {"file review", "long files"})
        share = (by.get("file review", 0) + by.get("long files", 0)) / planned if planned else 0
        return SpendEstimate(
            calls=calls,
            input_tokens=tokens_in,
            output_tokens=tokens_out,
            cost_usd=cost,
            rate_known=known,
            model_provider=self.provider,
            model_name=self.model,
            price_date=PRICE_DATE,
            source_files=self.source_files,
            review_files=0 if self.kind == "verify" else self.review_files,
            units=self.units,
            files_covered=round(self.review_files * share),
            follow_up_calls=by.get("miss pass", 0) + by.get("refute", 0) + by.get("refute new findings", 0) + verify_calls,
            verify_calls=verify_calls,
            output_per_call=self.output_per_call,
            access_calls=by.get("access review", 0),
            section_calls=by.get("long files", 0),
        )

    def lines(self) -> list[str]:
        title = {"assess": "assess", "resume": "resume", "verify": "verify"}[self.kind]
        out = [f"Budget for {title}"]
        if self.kind == "resume":
            out.append(f"  {self.progress or 'Saved progress found'}; {self.spent_calls:,} calls already used.")
            out.append("  Finished work is kept. The calls below are new calls for this resume.")
        elif self.kind != "verify":
            out.append(f"  {self.review_files:,} files to review in {self.units:,} units")
        rows: list[tuple[str, int, bool]] = []
        access = self.access_calls(self.recommended)
        if access:
            rows.append(("access review", access, False))
        rows += [(s.name, s.calls, s.assumed) for s in self.steps if s.calls]
        if self.headroom:
            rows.append(("headroom", self.headroom, True))
        for name, calls, assumed in rows:
            out.append(f"  {name:<24}{('~' if assumed else '') + f'{calls:,}':>8} calls")
        if not rows:
            out.append("  No model calls are needed.")
            return out
        if self.basis:
            out.append(f"  ~ assumed from {self.basis}")
        resume = self.kind == "resume"
        full = self.estimate(self.recommended if resume else self.offered_calls)
        if resume:
            out.append(f"  calls to finish  about {self.recommended:,} more")
        else:
            out.append(f"  max_calls  {self.current_calls:,} now -> {self.offered_calls:,} recommended")
        out.append(f"  workers    {self.current_workers} now -> {self.workers} recommended")
        out.append(f"  estimated cost  {_usd(full)} for about {full.calls:,} calls on {self.provider}/{self.model}")
        if self.short and not resume:
            now = self.estimate()
            out.append(f"  At the current {self.current_calls:,} calls this run stops early ({_usd(now)}).")
        if self.separate_verify:
            out.append(f"  Verification on {self.verify_provider}/{self.verify_model} has its own max_calls allowance.")
        if self.cost_cap is not None and full.cost_usd is not None and full.cost_usd > self.cost_cap:
            out.append(f"  SILENTBLUE_MAX_COST_USD={self.cost_cap:g} is below this estimate and will stop the run early.")
        elif self.cost_cap is None and self.recommended > _LARGE_RUN:
            out.append("  This is a large run. SILENTBLUE_MAX_COST_USD can cap what it spends.")
        out += [f"  {note}" for note in self.notes]
        return out


def _usd(est: SpendEstimate) -> str:
    text = format_usd(est.cost_usd, est.rate_known)
    return "unknown" if text == "unknown" else f"${float(text):.2f}"


# ------------------------------------------------------------------ what earlier runs showed


def _history_path(state_dir: Path) -> Path:
    return state_dir / "budget-history.json"


def _repo_key(repo: Path) -> str:
    return hashlib.sha256(str(repo.resolve()).encode("utf-8")).hexdigest()[:16]


def load_history(state_dir: Path) -> dict:
    try:
        data = json.loads(_history_path(state_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def record_history(state_dir: Path, repo: Path, *, model: str = "", calls: int = 0, output_tokens: int = 0,
                   input_scale: float | None = None, files_read: int = 0, new_findings: int = 0,
                   workers: int = 0, overloaded: bool | None = None) -> None:
    """Remember observed usage. Failing to save it never fails a scan."""

    data = load_history(state_dir)
    models = data.setdefault("models", {})
    repos = data.setdefault("repos", {})
    if model and calls >= 5 and output_tokens > 0:
        seen = models.setdefault(model, {})
        seen["output"] = round(output_tokens / calls)
        if input_scale:
            seen["input_scale"] = round(min(3.0, max(0.4, input_scale)), 2)
    if model and overloaded is not None and workers:
        seen = models.setdefault(model, {})
        if overloaded:
            seen["workers_cap"] = max(2, workers // 2)
        elif calls >= 20 and seen.get("workers_cap"):
            raised = int(seen["workers_cap"]) + 2
            if raised >= 12:
                seen.pop("workers_cap")
            else:
                seen["workers_cap"] = raised
    if files_read >= 8:
        repos[_repo_key(repo)] = {"new_per_file": round(min(5.0, new_findings / files_read), 3)}
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        _history_path(state_dir).write_text(json.dumps(data, indent=1), encoding="utf-8")
    except OSError:
        pass


def overloaded(failures: list[str], calls: int) -> bool:
    hits = sum(1 for f in failures if f in _LOAD_FAILURES)
    return hits >= 3 and hits >= calls * 0.1


# ------------------------------------------------------------------ building a plan


def _tokens(chars: float) -> int:
    return int(chars / _CHARS_PER_TOKEN)


def _prompt_chars(name: str, repo: Path) -> int:
    from silentblue.prompts import load_prompt

    p = load_prompt(name, repo=repo)
    if name == "assess-system":
        return len(p.system)
    if name in {"assess-review", "assess-miss", "assess-refute"}:
        return len(p.user)  # sent with the assess-system text
    return len(p.system) + len(p.user)


def _workers(parallel: int, cap: int | None, current: int) -> int:
    """Same tiers as the size-based advice, measured in calls that can run together.

    A higher setting the operator chose is kept unless calls were failing.
    """

    chosen = max(current, _recommend_workers(parallel * 4))
    return min(chosen, cap) if cap else chosen


_detected: dict[str, tuple[list[Finding], list[Finding]]] = {}


def _detector_rows(root: Path, scope: ScopeResult, config: AppConfig, previous: FinalReport | None):
    """(rows as D5 sees them, rows as the verifier sees them)."""

    # An earlier report is close enough for sizing and spares a full detect.
    if previous is not None and previous.stages.get("d8") in {"completed", "cached"}:
        rows = [f.model_copy(update={"verification": None}) for f in previous.findings if f.origin == "detector"
                and f.rule_id != "dependency-vulnerable"]
        return rows, rows
    from silentblue.detectors import detect

    key = hashlib.sha256(f"{root}|{config.scope.model_dump_json()}|{scope.model_dump_json()}".encode()).hexdigest()
    if key not in _detected:
        raw, _ = detect(root, scope)
        if len(_detected) > 3:
            _detected.clear()
        _detected[key] = (raw, _rank(root, scope, config, raw))
    return _detected[key]


def _rank(root: Path, scope: ScopeResult, config: AppConfig, raw: list[Finding]) -> list[Finding]:
    from silentblue.cluster import assign_clusters
    from silentblue.detectors import deduplicate
    from silentblue.rank import prioritize
    from silentblue.reach import apply_reach

    merged, _ = deduplicate(raw)
    ranked, _ = apply_reach(root, merged, [f.path for f in scope.files], scope=scope, scope_config=config.scope)
    return assign_clusters(prioritize(ranked))


def _verify_steps(root: Path, findings: list[Finding], sizes: dict[str, int], config: AppConfig, scale: float):
    """(steps, headroom) for verifying known findings."""

    from silentblue.verify import verify_workload

    clusters, single, split = verify_workload(root, findings)
    frame = _prompt_chars("verify-finding", root) + 1200
    limit = max(8000, config.budgets.max_excerpt_bytes)
    sample = findings[:200]
    body = sum(min(limit, sizes.get(f.file, 4000), 5000) for f in sample) / len(sample) if sample else 4000
    one = int(_tokens(frame + body) * scale)
    expected_split = math.ceil(split * _SPLIT_RATE)
    steps = [
        Step("verify clusters", clusters, int(_tokens(_prompt_chars("verify-cluster", root) + 14000) * scale), True),
        Step("verify findings", single, one, True),
        Step("verify split clusters", expected_split, one, True, True),
    ]
    headroom = (split - expected_split) + math.ceil((single + split) * _HOP_RATE)
    return steps, headroom, one


def _base(config: AppConfig, history: dict) -> tuple[dict, float, float, int | None]:
    from silentblue.verify import verify_model_config

    m = config.model
    v = verify_model_config(m)
    models = history.get("models", {})
    seen, v_seen = models.get(f"{m.provider}/{m.name}", {}), models.get(f"{v.provider}/{v.name}", {})
    base = dict(
        provider=m.provider, model=m.name, verify_provider=v.provider, verify_model=v.name,
        output_per_call=int(seen.get("output") or typical_output_tokens(m.provider, m.name)),
        verify_output_per_call=int(v_seen.get("output") or typical_output_tokens(v.provider, v.name)),
        current_calls=m.max_calls, current_workers=config.budgets.workers, cost_cap=config.budgets.max_cost_usd,
        separate_verify=(v.provider, v.name, v.base_url) != (m.provider, m.name, m.base_url),
    )
    return base, float(seen.get("input_scale") or 1.0), float(v_seen.get("input_scale") or 1.0), seen.get("workers_cap")


def plan_verify(root: Path, scope: ScopeResult, config: AppConfig, state_dir: Path, findings: list[Finding]) -> BudgetPlan:
    from silentblue.scope import is_source_path

    base, _scale, v_scale, cap = _base(config, load_history(state_dir))
    sizes = {f.path: f.size for f in scope.files}
    steps, headroom, _ = _verify_steps(root, findings, sizes, config, v_scale)
    parallel = sum(s.calls for s in steps[1:]) + headroom
    return BudgetPlan(
        **{**base, "provider": base["verify_provider"], "model": base["verify_model"],
           "output_per_call": base["verify_output_per_call"], "separate_verify": False},
        kind="verify", steps=tuple(s for s in steps if s.calls), headroom=headroom,
        workers=_workers(parallel, cap, config.budgets.workers), findings=len(findings),
        source_files=sum(1 for f in scope.files if is_source_path(f.path, f.language)),
        basis="typical retries and extra context requests",
    )


def plan_assess(
    root: Path,
    scope: ScopeResult,
    config: AppConfig,
    state_dir: Path,
    *,
    previous: FinalReport | None = None,
    output_dir: Path | None = None,
    cwd: Path | None = None,
    fresh: bool = False,
    resume: RunState | None = None,
    resume_stage: str = "",
    after: RunState | None = None,
    unscaled: bool = False,
) -> BudgetPlan:
    """Plan a new assess run, the rest of a saved one, or (``after``) restate a finished one."""

    from silentblue.access import MODEL_ACCESS_RULES, analyze, path_packet
    from silentblue.access_review import _PACKET_BYTES, _candidates, later_calls
    from silentblue.assess import _carried_findings, _refutable, _section_spans, _threat_card, miss_paths, retryable_units
    from silentblue.manifests import ruleset_digest
    from silentblue.reviewlist import build_review_list
    from silentblue.scope import is_source_path

    b = config.budgets
    per_unit = max(1, b.max_files_per_unit)
    history = load_history(state_dir)
    base, scale, v_scale, cap = _base(config, history)
    if unscaled:
        scale = v_scale = 1.0
    sizes = {f.path: f.size for f in scope.files}
    source_files = sum(1 for f in scope.files if is_source_path(f.path, f.language))
    state = resume or after

    if state is not None:
        paths, note = list(state.review_paths), state.review_note
        if resume is not None and resume_stage in {"d3", "d4"}:
            raw, ranked = _detector_rows(root, scope, config, previous)
            model_rows = [f for f in state.findings if f.origin == "assessment"]
            raw, ranked = [*model_rows, *raw], [*model_rows, *ranked]
        else:
            raw = ranked = list(state.findings)
            if not state.reach_applied and resume is not None and resume_stage != "d8":
                ranked = _rank(root, scope, config, raw)
    else:
        paths, note = build_review_list(root, scope, state_dir, output_dir=output_dir, cwd=cwd)
        raw, ranked = _detector_rows(root, scope, config, None if fresh else previous)
        listed = set(paths)
        for f in raw:
            if f.verdict == "inconclusive" and f.file not in listed:
                paths.append(f.file)
                listed.add(f.file)
        shell = RunState(tool_version=__version__, ruleset_digest=ruleset_digest(), fresh=fresh, run_id="plan",
                         repo=str(root), repo_name=root.name, started_at="", stop_after="d9", scope=scope)
        carried = _carried_findings(root, config.output.dirname, shell, output_dir=output_dir, cwd=cwd)
        raw, ranked = [*carried, *raw], [*carried, *ranked]

    units = [u.paths for u in state.units] if state is not None and state.units else [
        paths[i : i + per_unit] for i in range(0, len(paths), per_unit)]
    pending = units
    d6_open = bool(paths)
    begun: list[int] = []  # rounds already read in units cut short
    progress = ""
    if resume is not None:
        from silentblue.outcome import stopped_at

        progress = stopped_at(resume)
        done = set(resume.reviewed_units) - set(retryable_units(resume))
        pending = [u.paths for u in resume.units if u.unit_id not in done]
        begun = [resume.review_rounds.get(u.unit_id, 0) for u in resume.units if u.unit_id not in done]
        if resume_stage in {"d6", "d7", "d8"}:
            d6_open = resume_stage == "d6" and "stopped" in {resume.refute_status, resume.miss_status}

    def excerpt(path: str) -> float:
        return min(sizes.get(path, 0), b.max_excerpt_bytes) * _LINE_NUMBER_GROWTH + len(path) + 6

    def sections_of(group: list[list[str]]) -> int:
        total = 0
        for unit in group:
            most = 0
            for path in unit:
                if sizes.get(path, 0) > b.max_excerpt_bytes:
                    try:
                        blob = (root / path).read_bytes()
                    except OSError:
                        continue
                    if b"\0" not in blob[:1024]:
                        most = max(most, len(_section_spans(blob, b.max_excerpt_bytes, b.max_sections_per_file)[0]))
            total += most
        return total

    def avg(group: list[list[str]]) -> float:
        return sum(excerpt(p) for u in group for p in u) / len(group) if group else 0.0

    card = len(_threat_card(root, state_dir, output_dir=output_dir, cwd=cwd))
    system = _prompt_chars("assess-system", root)
    review_frame = system + _prompt_chars("assess-review", root) + card + 600
    sections = sections_of(pending)
    later_sections = sections
    unread_units = [u for i, u in enumerate(pending) if not (begun and begun[i])]
    sections = max(0, sections - sum(max(0, n - 1) for n in begun))

    result = analyze(root, list(sizes), config.scope)
    candidates = _candidates(result, paths) if paths and b.access_review_share > 0 else []
    if resume is not None:
        candidates = [] if resume_stage in {"d5", "d6", "d7", "d8"} else [c for c in candidates if c.key not in resume.access_reviews]
    access_tokens = 0
    if candidates:
        probe = candidates[:5]
        body = sum(len(path_packet(result, c, _PACKET_BYTES)[0]) for c in probe) / len(probe)
        access_tokens = int(_tokens(_prompt_chars("assess-access", root) + card + body) * scale)

    steps = [
        Step("file review", len(unread_units), int(_tokens(review_frame + avg(unread_units)) * scale)),
        Step("long files", sections, int(_tokens(review_frame + b.max_excerpt_bytes * _LINE_NUMBER_GROWTH) * scale)),
    ]
    headroom = math.ceil((len(pending) + sections) * _RETRY_RATE) if pending else 0

    learned = history.get("repos", {}).get(_repo_key(root), {}).get("new_per_file")
    rate = _NEW_PER_FILE if learned is None else float(learned)
    basis = "typical model output" if learned is None else "the last assess run on this repository"
    new = 0
    if after is None:
        from silentblue.roles import path_role

        unread = sum(1 for u in pending for p in u if path_role(p) == "product")
        new = math.ceil(unread * rate) + math.ceil(len(candidates) * _NEW_PER_ACCESS)
        if state is None and any(f.origin == "assessment" and f.rule_id not in MODEL_ACCESS_RULES for f in raw):
            new = new // 4  # most of what the model would find is carried over

    verifying = config.verify in {"auto", "on"} and bool(paths)
    if d6_open:
        seen = set(resume.miss_done) if resume is not None else set()
        judged = set(resume.refute_done) if resume is not None else set()
        clean = [p for p in miss_paths(root, scope, paths, raw, config.scope) if p not in seen]
        chunks = [clean[i : i + per_unit] for i in range(0, len(clean), per_unit)]
        if not verifying:
            refute_tokens = int(_tokens(system + _prompt_chars("assess-refute", root) + 200) * scale)
            steps.append(Step("refute", sum(1 for f in raw if _refutable(f) and f"{f.file}|{f.line}|{f.rule_id}" not in judged),
                              refute_tokens))
        steps.append(Step("miss pass", len(chunks), int(_tokens(system + _prompt_chars("assess-miss", root) + avg(chunks)) * scale)))
        if not verifying:
            steps.append(Step("refute new findings", new, refute_tokens, assumed=True))
    parallel = max(len(pending), len(candidates))
    if verifying or config.verify == "on":
        v_steps, v_room, one = _verify_steps(root, ranked, sizes, config, v_scale)
        steps += v_steps
        steps.append(Step("verify new findings", new, one, True, True))
        headroom += v_room + math.ceil(new * _HOP_RATE)
        parallel = max(parallel, sum(s.calls for s in v_steps[1:]) + new)

    notes: list[str] = []
    if cap:
        notes.append(f"Workers are held to {cap} because an earlier run hit timeouts or rate limits.")
    return BudgetPlan(
        **{**base, "separate_verify": base["separate_verify"] and verifying},
        kind="resume" if resume is not None else "assess",
        steps=tuple(s for s in steps if s.calls),
        workers=_workers(parallel, cap, b.workers),
        headroom=headroom,
        spent_calls=resume.model_calls if resume is not None else 0,
        progress=progress,
        access_candidates=len(candidates),
        access_share=b.access_review_share,
        access_later=later_calls(len(pending), later_sections),
        access_tokens=access_tokens,
        source_files=source_files,
        review_files=len(paths),
        units=len(units),
        per_unit=per_unit,
        findings=len(ranked),
        basis=basis,
        review_note=note,
        notes=tuple(notes),
    )


def advice_for(assess: BudgetPlan, verify: BudgetPlan) -> BudgetAdvice:
    """The familiar advice lines, filled from measured plans."""

    generic = recommend_budget(
        source_files=assess.source_files, review_files=assess.review_files, finding_count=assess.findings,
        max_files_per_unit=assess.per_unit, current_workers=assess.current_workers,
        current_max_calls=assess.current_calls,
    )
    needed = max(assess.recommended, verify.recommended)
    workers = max(assess.workers, verify.workers)
    under = assess.current_calls < needed or assess.current_workers != workers
    notes: list[str] = []
    if assess.current_calls < needed:
        notes.append(f"Current SILENTBLUE_MAX_CALLS={assess.current_calls} is below the {needed} calls a full run needs.")
    parts = [f"{s.calls} {s.name}" for s in assess._fit(max(assess.recommended, 1))]
    if assess.headroom:
        parts.append(f"{assess.headroom} headroom")
    if parts:
        notes.append("Assess: " + ", ".join(parts) + ".")
    notes += [n for n in generic.notes if "SILENTBLUE_MAX_CALLS" not in n and not n.startswith("Recommended ceilings")]
    notes += list(assess.notes)
    return BudgetAdvice(workers, assess.recommended, verify.recommended, assess.current_workers,
                        assess.current_calls, under, tuple(notes))
