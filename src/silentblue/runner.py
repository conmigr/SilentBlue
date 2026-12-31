"""Scan orchestration for the detect profile."""

from __future__ import annotations

import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError

from silentblue import __version__
from silentblue.checkpoints import CheckpointStore, prune_repo_runs
from silentblue.config import load_config
from silentblue.cost import actual_cost, estimate_spend, format_budget_advice, format_usd
from silentblue.envfile import load_operator_env
from silentblue.errors import SilentBlueError, UsageError
from silentblue.assess import prepare_graph, retryable_units
from silentblue.outcome import scan_outcome
from silentblue.manifests import ruleset_digest
from silentblue.model import HttpModelClient, ModelClient, configured_model
from silentblue.models import (
    ANALYSIS_STAGES,
    ASSESS_STAGES,
    STAGES,
    AppConfig,
    FinalReport,
    RunState,
    ScanResult,
    StageName,
    StageOutcome,
)
from silentblue.paths import is_reparse_point, is_within
from silentblue.scope import is_source_path
from silentblue.redact import configure_logging, redact
from silentblue.reach import product_gap
from silentblue.report import build_report, write_report
from silentblue.runtime import StageContext
from silentblue.stages import STAGE_RUNNERS
from silentblue.workspace import (
    REMEDIATION_SUBDIR,
    assert_workspace_subdir,
    manifest_dir_for,
    remediation_dir_for,
    repo_workspace,
    report_dir_for,
)

logger = logging.getLogger(__name__)


def run_scan(
    *,
    repo: Path,
    stop_after: str = "d9",
    config_path: Path | None = None,
    state_dir: Path | None = None,
    output_dir: Path | None = None,
    manifest_dir: Path | None = None,
    resume: bool = False,
    fresh: bool = False,
    cwd: Path | None = None,
    argv: list[str] | None = None,
    profile: str | None = None,
    client: ModelClient | None = None,
    formats: set[str] | None = None,
    on_status=None,
    on_progress=None,
    on_usage=None,
    stop_event=None,
    osv: bool | None = None,
    advisory_fetch=None,
    retain_advisories: bool = False,
    verify: str | bool | None = None,
    max_calls: int | None = None,
) -> ScanResult:
    """Run the detect pipeline and write a report when the scope is non-empty."""

    configure_logging()
    outcomes: dict[str, StageOutcome] = {stage: "not_run" for stage in STAGES}
    exit_code = 0
    message = "ok"
    finding_count = 0
    report_dir: str | None = None
    findings_path: str | None = None
    manifest_path: str | None = None
    repo_name = repo.name
    run_id = ""
    profile_name = profile or "detect"
    model_calls = 0
    degraded = False
    estimated_cost: float | None = None
    actual: float | None = None
    usage_known = True
    rate_known = True
    outcome: list[str] = []
    outcome_cli: list[str] = []
    try:
        root = _require_repo(repo)
        repo_name = root.name
        if resume and fresh:
            raise UsageError("--fresh and --resume cannot be used together")
        load_operator_env(root, cwd or Path.cwd())
        loaded = _apply_verify_setting(load_config(config_path, cwd or Path.cwd(), root, profile), verify)
        config = _apply_budget_env(_prepare_model(loaded), max_calls=max_calls)
        profile_name = config.profile
        selected = _stages_for(stop_after)
        state_root = resolve_state_dir(state_dir, root)
        _assert_output_available(root, config.output.dirname, output_dir=output_dir, cwd=cwd)
        active = _model_client(config, client)
        ctx = StageContext(config, active)
        ctx.state_dir = state_root
        ctx.output_dir = output_dir
        ctx.cwd = cwd
        ctx.on_progress = on_progress
        ctx.on_usage = on_usage
        ctx.stop_event = stop_event
        run_id = _run_id(root, config)
        store = CheckpointStore(state_root / "runs" / run_id)
        if fresh:
            prune_repo_runs(state_root, root)
            store.reset()
        elif resume:
            if config.profile == "assess":
                _require_saved(store, root)
            store.checkpoint_dir.mkdir(parents=True, exist_ok=True)
        else:
            store.reset()
        now = datetime.now(timezone.utc)
        state = RunState(
            tool_version=__version__,
            ruleset_digest=ruleset_digest(),
            fresh=fresh,
            run_id=run_id,
            repo=str(root),
            repo_name=repo_name,
            started_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            stop_after=_as_stage(stop_after),
        )
        state, outcomes = _run_stages(
            state, ctx, store, selected, outcomes, resume, on_status
        )
        osv_on = config.advisories == "osv" if osv is None else osv
        kept_note = ""
        if osv_on and outcomes.get("d5") in {"completed", "cached"} and state.scope is not None:
            from silentblue.supply import apply_advisories

            state = apply_advisories(state, fetch=advisory_fetch)
        elif (retain_advisories or (resume and config.profile == "assess")) and not fresh and state.scope is not None:
            from silentblue.supply import retain_advisories as _retain_advisories

            previous = _previous_report(root, config.output.dirname, output_dir=output_dir, cwd=cwd)
            if previous is not None:
                state, kept_note = _retain_advisories(state, previous)
        if (
            state.scope is not None
            and outcomes.get("d8") in {"completed", "cached"}
            and _should_verify(config, state, outcomes)
        ):
            if resume:
                state = _keep_verdicts(state, _previous_report(root, config.output.dirname, output_dir=output_dir, cwd=cwd),
                                       store.load_verified(), ctx)
            if on_status is not None:
                on_status("stage verify started")
            ctx.on_status = on_status
            ctx.store = store
            state = _run_verify_pass(state, ctx, config, root, state_root, client, output_dir, cwd)
            if on_status is not None:
                on_status(f"stage verify {state.verify_status or 'completed'}")
        degraded = state.degraded
        model_calls = state.model_calls
        state = _attach_cost(state, config, ctx)
        estimated_cost = state.estimated_cost_usd
        rate_known = state.rate_known
        actual, actual_rate_known = actual_cost(
            state.input_tokens,
            state.output_tokens,
            provider=state.model_provider,
            model_name=state.model_name,
            usage_known=state.usage_known,
            made_calls=state.model_calls > 0,
            spent_usd=state.spent_usd,
        )
        usage_known = state.usage_known
        rate_known = rate_known and actual_rate_known
        outcomes["d9"] = "completed"
        try:
            report = build_report(
                state,
                outcomes,
                generated_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                profile=config.profile,
                state_dir=state_root,
                output_dir=output_dir,
                cwd=cwd,
            )
            path = write_report(
                report,
                root,
                config.output.dirname,
                now,
                formats=formats,
                output_dir=output_dir,
                cwd=cwd,
            )
        except Exception:
            outcomes["d9"] = "not_run"
            raise
        finding_count = len(report.findings)
        report_dir = str(path.parent)
        findings_path = str(path)
        message = (
            f"scanned {report.metrics.files} files, reported {finding_count} control gaps"
        )
        if stop_event is not None and stop_event.is_set():
            message = f"{message}; scan stopped"
        if degraded and state.advisories == "degraded":
            exit_code = 1
            message = f"{message}; assessment degraded; {_advisory_failure(state.advisory_note)}"
        elif state.advisories == "degraded":
            exit_code = 1
            message = f"{message}; {_advisory_failure(state.advisory_note)}"
        elif degraded:
            exit_code = 1
            message = f"{message}; assessment degraded"
        if config.profile == "assess":
            message = f"{message}; {_assess_outcome(report, ctx)}"
        gate = _release_gate(report)
        if gate:
            if exit_code == 0:
                exit_code = 1
            message = f"{message}; {gate}"
        if kept_note:
            message = f"{message}; {kept_note}"
        owner_stopped = state.review_stop == "owner" or (stop_event is not None and stop_event.is_set())
        warnings: list[str] = []
        if state.advisories == "degraded":
            warnings.append(_advisory_failure(state.advisory_note) + " Exit code is 1 until it completes.")
        if degraded and not report.metrics.model_review == "incomplete":
            warnings.append(
                "Some model calls failed or returned unusable replies outside the file review. "
                "Results may be incomplete; exit code is 1."
            )
        needed = 0
        if config.profile == "assess" and _unfinished(state):
            try:
                needed = plan_budget(repo=root, kind="resume", state_dir=state_root, output_dir=output_dir, cwd=cwd,
                                     report=report, config=config).recommended
            except Exception:
                logger.warning("resume estimate failed", exc_info=True)
        for surface in ("session", "cli"):
            lines = scan_outcome(
                report,
                state,
                profile=config.profile,
                workers=config.budgets.workers,
                max_calls=config.model.max_calls,
                budget_exhausted=ctx.budget_exhausted or state.review_stop == "budget",
                cost_cap=ctx.cost_cap_hit(),
                calls_needed=needed,
                calls_now=ctx.model_calls - ctx.resumed_calls,
                owner_stopped=owner_stopped,
                surface=surface,
                repo=str(root),
                warnings=warnings,
            )
            if surface == "session":
                outcome = lines
            else:
                outcome_cli = lines
    except SilentBlueError as exc:
        exit_code = exc.exit_code
        message = str(exc)
        logger.warning("%s", message)
    except Exception as exc:
        exit_code = 1
        message = redact(str(exc))
        logger.exception("scan failed")
    try:
        resolved_manifest_dir = (
            manifest_dir
            if manifest_dir is not None
            else (
                manifest_dir_for(repo, None, output_dir=output_dir, cwd=cwd)
                if repo.expanduser().is_dir()
                else (cwd or Path.cwd())
            )
        )
        manifest_path = str(
            _write_manifest(
                resolved_manifest_dir,
                argv=argv or [],
                repo_name=repo_name,
                run_id=run_id,
                profile=profile_name,
                stop_after=stop_after,
                exit_code=exit_code,
                message=message,
                outcomes=outcomes,
                finding_count=finding_count,
                model_calls=model_calls,
                findings_path=findings_path,
                estimated_cost_usd=estimated_cost,
                actual_cost_usd=actual,
                usage_known=usage_known,
                rate_known=rate_known,
            )
        )
    except (OSError, SilentBlueError) as exc:
        logger.warning("manifest was not written: %s", getattr(exc, "strerror", None) or str(exc) or "unwritable")
    return ScanResult(
        exit_code=exit_code,
        message=message,
        finding_count=finding_count,
        report_dir=report_dir,
        findings_path=findings_path,
        manifest_path=manifest_path,
        estimated_cost_usd=estimated_cost,
        actual_cost_usd=actual,
        usage_known=usage_known,
        rate_known=rate_known,
        outcome=outcome,
        outcome_cli=outcome_cli,
    )


def estimate_repo(
    *,
    repo: Path,
    config_path: Path | None = None,
    cwd: Path | None = None,
    profile: str | None = None,
    verify: str | bool | None = None,
    state_dir: Path | None = None,
    output_dir: Path | None = None,
) -> tuple[int, str]:
    """Print a spend-free scope preview. Model calls stay at zero."""

    configure_logging()
    from silentblue.scope import collect_scope

    root = _require_repo(repo)
    load_operator_env(root, cwd or Path.cwd())
    loaded = _apply_verify_setting(load_config(config_path, cwd or Path.cwd(), root, profile), verify)
    config = _apply_budget_env(_prepare_model(loaded))
    scope = collect_scope(root, config.scope, extra_exclude_dirs={config.output.dirname})
    if not scope.files:
        raise UsageError("empty scope: no files left after exclusions")
    languages: dict[str, int] = {}
    total = 0
    for item in scope.files:
        total += item.size
        languages[item.language] = languages.get(item.language, 0) + 1
    primary = sorted(languages.items(), key=lambda item: (-item[1], item[0]))[0][0]
    source_files = sum(1 for item in scope.files if is_source_path(item.path, item.language))
    from silentblue.budget import _detector_rows, advice_for, plan_assess, plan_verify

    work = cwd or Path.cwd()
    state_root = resolve_state_dir(state_dir, root)
    previous = _previous_report(root, config.output.dirname, output_dir=output_dir, cwd=work)
    assess_config = config if config.profile == "assess" else _budget_config(root, config_path, work)
    assess_plan = plan_assess(root, scope, assess_config, state_root, previous=previous, output_dir=output_dir, cwd=work)
    known = list(previous.findings) if previous is not None else _detector_rows(root, scope, assess_config, None)[1]
    verify_plan = plan_verify(root, scope, assess_config, state_root, known)
    review_note = assess_plan.review_note if config.profile == "assess" else ""
    if config.profile == "assess":
        estimate = assess_plan.estimate()
    elif config.verify == "on":
        estimate = plan_verify(root, scope, config, state_root, _detector_rows(root, scope, config, previous)[1]).estimate()
    else:
        estimate = estimate_spend(
            profile=config.profile, source_files=source_files, max_calls=config.model.max_calls,
            max_units=config.budgets.max_units, max_files_per_unit=config.budgets.max_files_per_unit,
            max_excerpt_bytes=config.budgets.max_excerpt_bytes, provider=config.model.provider,
            model_name=config.model.name, verify=config.verify,
        )
    advice = advice_for(assess_plan, verify_plan)
    lines = [
        f"silentblue {__version__}",
        f"repo: {root.name}",
        f"files: {len(scope.files)}",
        f"bytes: {total}",
        f"primary_language: {primary}",
        "model_calls: 0",
        f"profile: {config.profile}",
        f"estimated_model_calls: {estimate.calls}",
        f"estimated_input_tokens: {estimate.input_tokens}",
        f"estimated_output_tokens: {estimate.output_tokens}",
        f"assumed_output_tokens_per_call: {estimate.output_per_call} (thinking included)",
        f"estimated_cost_usd: {format_usd(estimate.cost_usd, estimate.rate_known)}",
        f"price_table: {estimate.price_date}",
        f"workers: {config.budgets.workers}",
        f"estimated_units: {estimate.units}",
        f"source_files: {estimate.source_files}",
        f"review_files: {estimate.review_files}",
        f"files_in_budget: {estimate.files_covered}",
        f"follow_up_calls: {estimate.follow_up_calls}",
        f"verify_calls: {estimate.verify_calls}",
    ]
    if estimate.access_calls or estimate.section_calls:
        lines += [f"access_review_calls: {estimate.access_calls}", f"long_file_calls: {estimate.section_calls}"]
    lines.extend(format_budget_advice(advice))
    if scope.submodules:
        lines.append(f"submodules: {len(scope.submodules)}")
    if scope.submodule_gaps:
        lines.append(
            "submodule_gaps: "
            + ", ".join(f"{item.path} ({item.reason})" for item in scope.submodule_gaps[:8])
        )
    if review_note:
        lines.append(f"review_list: {review_note}")
    if estimate.model_name:
        lines.append(f"model: {estimate.model_provider}/{estimate.model_name}")
    return 0, "\n".join(lines)


def _budget_config(root: Path, config_path: Path | None, cwd: Path) -> AppConfig:
    """The assess settings a budget is planned against, even from a detect command."""

    loaded = load_config(config_path, cwd, root, "assess")
    return _apply_budget_env(_prepare_model(_apply_verify_setting(loaded, None)))


def plan_budget(
    *,
    repo: Path,
    kind: str = "assess",
    state_dir: Path | None = None,
    output_dir: Path | None = None,
    cwd: Path | None = None,
    fresh: bool = False,
    report: FinalReport | None = None,
    config: AppConfig | None = None,
):
    """Measure the calls one command needs. ``kind`` is assess, resume, verify, or both."""

    from silentblue.budget import _detector_rows, plan_assess, plan_verify
    from silentblue.scope import collect_scope

    root = _require_repo(repo)
    work = cwd or Path.cwd()
    load_operator_env(root, work)
    config = config or _budget_config(root, None, work)
    state_root = resolve_state_dir(state_dir, root)
    scope = collect_scope(root, config.scope, extra_exclude_dirs={config.output.dirname})
    if report is None:
        report = _previous_report(root, config.output.dirname, output_dir=output_dir, cwd=work)
    if kind == "verify":
        return plan_verify(root, scope, config, state_root, list(report.findings) if report is not None else [])
    saved, stage = (None, "")
    if kind == "resume":
        store = CheckpointStore(state_root / "runs" / _run_id(root, config))
        _require_saved(store, root)
        saved, stage = _saved_point(store, root)
        if saved is not None and stage == "d8":
            saved = _keep_verdicts(saved, report, store.load_verified())
    plan = plan_assess(
        root, saved.scope if saved is not None and saved.scope is not None else scope, config, state_root,
        previous=report, output_dir=output_dir, cwd=work, fresh=fresh, resume=saved, resume_stage=stage,
    )
    if kind == "both":
        known = list(report.findings) if report is not None else _detector_rows(root, scope, config, None)[1]
        return plan, plan_verify(root, scope, config, state_root, known)
    return plan


def _match(root: Path) -> dict:
    return dict(repo=str(root), tool_version=__version__, ruleset_digest=ruleset_digest())


def _require_saved(store: CheckpointStore, root: Path) -> None:
    """Refuse to turn a resume into a new paid run when nothing usable is saved."""

    if store.load("d0", **_match(root)) is not None:
        return
    version = store.saved_version()
    why = (f"the saved run was made by Silent Blue {version} and cannot be continued by this version"
           if version else "no saved assess run for this repository and model")
    raise UsageError(f"nothing to resume: {why}. Start a new assess scan instead.")


def _saved_point(store: CheckpointStore, root: Path) -> tuple[RunState | None, str]:
    """Walk forward as _run_stages does; later checkpoints can outlive a stage about to rerun."""

    saved, stage = None, ""
    match = _match(root)
    for name in ("d3", "d4", "d5", "d6", "d7", "d8"):
        loaded = store.load(name, **match) or store.load_partial(name, **match)  # type: ignore[arg-type]
        if loaded is None:
            break
        saved, stage = loaded, name
        if name == "d4" and (set(loaded.reviewed_units) < {u.unit_id for u in loaded.units} or retryable_units(loaded)):
            break
        if name == "d6" and "stopped" in {loaded.refute_status, loaded.miss_status}:
            break
    return saved, stage


def _unfinished(state: RunState) -> bool:
    return bool(
        set(state.reviewed_units) < {u.unit_id for u in state.units}
        or retryable_units(state)
        or "stopped" in {state.refute_status, state.miss_status}
        or state.verify_status == "partial"
    )


def saved_progress(*, repo: Path, state_dir: Path | None = None, cwd: Path | None = None) -> str:
    """One line on where an unfinished assess run stopped, or "" when there is none."""

    root = _require_repo(repo)
    work = cwd or Path.cwd()
    load_operator_env(root, work)
    config = _budget_config(root, None, work)
    store = CheckpointStore(resolve_state_dir(state_dir, root) / "runs" / _run_id(root, config))
    if not store.checkpoint_dir.is_dir():
        return ""
    saved, stage = _saved_point(store, root)
    if saved is None:
        return ""
    if stage == "d8":
        saved = _keep_verdicts(saved, None, store.load_verified())
    if not saved.model_calls or not _unfinished(saved):
        return ""
    from silentblue.outcome import stopped_at

    return f"{stopped_at(saved)}; {saved.model_calls:,} calls used"


def _keep_verdicts(state: RunState, previous: FinalReport | None, verified: RunState | None = None,
                   ctx: StageContext | None = None) -> RunState:
    """On resume, findings already verified in this run are not checked again."""

    rows: list = []
    update: dict = {}
    if verified is not None and verified.started_at == state.started_at and verified.tool_version == state.tool_version:
        rows += verified.findings
        update = {k: getattr(verified, k) for k in ("model_calls", "input_tokens", "output_tokens", "cached_tokens",
                                                     "spent_usd", "usage_known", "verify_status")}
    if previous is not None and previous.version == state.tool_version and previous.ruleset_digest == state.ruleset_digest:
        rows += previous.findings
    done = {(f.case_id, f.file, f.line): f for f in rows if f.verification is not None}
    state = state.model_copy(update={**update, "findings": [done.get((f.case_id, f.file, f.line), f) for f in state.findings]})
    if ctx is not None and update:
        # Count earlier verification calls in the total without charging this resume for them.
        made, spent = ctx.calls_now(), ctx.spent_now()
        ctx.note_loaded(state)
        ctx.resumed_calls = ctx.model_calls - made
        ctx.resumed_usd = ctx.spent_usd - spent
    return state


def _remember_usage(state: RunState, config: AppConfig, ctx: StageContext, state_root: Path) -> None:
    from silentblue.access import MODEL_ACCESS_RULES
    from silentblue.assess import _successfully_read
    from silentblue.budget import overloaded, record_history
    from silentblue.roles import path_role

    made = ctx.model_calls - ctx.resumed_calls
    measured = state.usage_known and state.model_calls > 0 and not ctx.absorbed
    scale = None
    if measured and state.model_calls >= 5 and state.scope is not None:
        from silentblue.budget import plan_assess

        plain = state.model_copy(update={"findings": [f.model_copy(update={"verification": None}) for f in state.findings]})
        guess = plan_assess(Path(state.repo), state.scope, config, state_root, output_dir=ctx.output_dir,
                            cwd=ctx.cwd, after=plain, unscaled=True).estimate()
        if guess.calls and guess.input_tokens:
            scale = (state.input_tokens / state.model_calls) / (guess.input_tokens / guess.calls)
    listed = set(_successfully_read(state))
    read = sum(1 for p in listed if path_role(p) == "product")
    new = sum(1 for f in state.findings if f.origin == "assessment" and f.rule_id not in MODEL_ACCESS_RULES and f.file in listed)
    record_history(
        state_root, Path(state.repo), model=f"{config.model.provider}/{config.model.name}",
        calls=state.model_calls if measured else 0, output_tokens=state.output_tokens, input_scale=scale,
        files_read=read, new_findings=new, workers=config.budgets.workers,
        overloaded=overloaded(ctx.call_failures, made),
    )


def clean_repo(
    *,
    repo: Path,
    state_dir: Path | None = None,
    output_dir: Path | None = None,
    cwd: Path | None = None,
    config_path: Path | None = None,
    include_all: bool = False,
) -> tuple[int, str]:
    """Clear generated scan reports, remediation cases, manifests, and cached checkpoints for a repository."""

    import shutil

    configure_logging()
    root = _require_repo(repo)
    config = load_config(config_path, cwd or Path.cwd(), root)
    state_root = resolve_state_dir(state_dir, root)
    ws = repo_workspace(root, output_dir=output_dir, cwd=cwd)
    report_dir = report_dir_for(root, config.output.dirname, output_dir=output_dir, cwd=cwd)
    remediation_dir = remediation_dir_for(root, output_dir=output_dir, cwd=cwd)
    removed_files = 0
    if report_dir.exists() and not is_reparse_point(report_dir) and not is_within(root, report_dir):
        if include_all:
            removed_files += sum(1 for item in report_dir.rglob("*") if item.is_file())
            shutil.rmtree(report_dir, ignore_errors=True)
        else:
            keep = {"threat-model.json", "threat-model.html"}
            for item in list(report_dir.iterdir()):
                if is_reparse_point(item):
                    continue
                if item.name in keep:
                    continue
                if item.is_dir():
                    removed_files += sum(1 for sub in item.rglob("*") if sub.is_file())
                    shutil.rmtree(item, ignore_errors=True)
                elif item.is_file():
                    try:
                        item.unlink()
                        removed_files += 1
                    except OSError:
                        continue
    removed_cases = 0
    if remediation_dir.exists() and not is_reparse_point(remediation_dir) and not is_within(root, remediation_dir):
        removed_cases = sum(1 for item in remediation_dir.glob("*.json") if item.is_file())
        shutil.rmtree(remediation_dir, ignore_errors=True)
    if ws.exists() and not is_reparse_point(ws) and not is_within(root, ws):
        for manifest_item in list(ws.glob("run_manifest_*.json")):
            if manifest_item.is_file() and not is_reparse_point(manifest_item):
                try:
                    manifest_item.unlink()
                    removed_files += 1
                except OSError:
                    continue
    removed_runs = prune_repo_runs(state_root, root)
    lines = [
        f"silentblue {__version__}",
        f"repo: {root.name}",
        f"output workspace: {ws}",
        f"cleared report files: {removed_files}",
        f"cleared remediation cases: {removed_cases}",
        f"cleared checkpoints: {removed_runs}",
    ]
    if not include_all and (report_dir / "threat-model.json").is_file():
        lines.append("kept: threat-model.json (pass --all to remove threat model too)")
    return 0, "\n".join(lines)


def resolve_state_dir(flag: Path | None, repo: Path) -> Path:
    """Choose a writable state directory outside the repository."""

    if flag is not None:
        path = flag
    elif os.environ.get("SILENTBLUE_STATE_DIR"):
        path = Path(os.environ["SILENTBLUE_STATE_DIR"])
    else:
        path = Path.home() / ".silentblue" / "state"
    resolved = path.expanduser().resolve()
    if is_within(repo, resolved):
        raise UsageError("state directory must be outside the repository")
    resolved.mkdir(parents=True, exist_ok=True)
    probe = resolved / ".write_probe"
    try:
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
    except OSError as exc:
        raise UsageError(
            f"state directory is not writable: {exc.strerror or 'unwritable'}"
        ) from exc
    return resolved


def _run_stages(
    state: RunState,
    ctx: StageContext,
    store: CheckpointStore,
    selected: list[StageName],
    outcomes: dict[str, StageOutcome],
    resume: bool,
    on_status=None,
) -> tuple[RunState, dict[str, StageOutcome]]:
    reran = False
    for stage in selected:
        if stage == "d9":
            continue
        if stage in {"d4", "d6"} and resume and not reran:
            partial = store.load_partial(
                stage,
                repo=state.repo,
                tool_version=state.tool_version,
                ruleset_digest=state.ruleset_digest,
            )
            if partial is not None:
                state = partial.model_copy(update={"stop_after": state.stop_after})
                ctx.note_loaded(state)
        if on_status is not None:
            on_status(f"stage {stage} started")
        ctx.note_progress(stage=stage, model_calls=ctx.model_calls)
        prepare_graph(ctx, state)
        if stage in ASSESS_STAGES and ctx.config.profile != "assess":
            outcomes[stage] = "skipped"
            if on_status is not None:
                on_status(f"stage {stage} skipped")
            continue
        if resume and not reran:
            loaded = store.load(
                stage,
                repo=state.repo,
                tool_version=state.tool_version,
                ruleset_digest=state.ruleset_digest,
            )
            unfinished = loaded is not None and (
                (stage == "d4" and bool(retryable_units(loaded)))
                or (stage == "d6" and "stopped" in {loaded.refute_status, loaded.miss_status})
            )
            if loaded is not None and not unfinished:
                state = loaded.model_copy(update={"stop_after": state.stop_after})
                ctx.note_loaded(state)
                outcomes[stage] = "cached"
                continue
            if loaded is not None:
                state = loaded.model_copy(update={"stop_after": state.stop_after})
                ctx.note_loaded(state)
        reran = True
        before = ctx.degraded
        ctx.store = store
        state = STAGE_RUNNERS[stage](state, ctx)
        finished = True
        if stage == "d4":
            finished = set(state.reviewed_units) >= {unit.unit_id for unit in state.units} and not retryable_units(
                state
            )
        store.save(stage, state, complete=finished)
        outcomes[stage] = "degraded" if ctx.degraded and not before else "completed"
        if on_status is not None:
            on_status(f"stage {stage} {outcomes[stage]}")
    return state, outcomes


def _stages_for(stop_after: str) -> list[StageName]:
    stage = _as_stage(stop_after)
    if stage == "d9":
        return list(STAGES)
    index = ANALYSIS_STAGES.index(stage)
    return list(ANALYSIS_STAGES[: index + 1])


def _as_stage(stop_after: str) -> StageName:
    if stop_after not in STAGES:
        raise UsageError("stop-after must be d0, d1, d2, d3, d4, d5, d6, d7, d8, or d9")
    return stop_after  # type: ignore[return-value]


def _require_repo(repo: Path) -> Path:
    root = repo.expanduser().resolve()
    if not root.is_dir():
        raise UsageError("repository path is not a directory")
    return root


def _assert_output_available(
    repo: Path,
    dirname: str,
    *,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> None:
    ws = repo_workspace(repo, output_dir=output_dir, cwd=cwd)
    assert_workspace_subdir(repo, ws, dirname, label="report directory")


def _run_id(repo: Path, config: AppConfig) -> str:
    blob = (
        f"{repo.resolve()}|{config.profile}|{config.model.provider}|"
        f"{config.model.name}|{config.scope.model_dump_json()}"
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def _apply_budget_env(config: AppConfig, *, max_calls: int | None = None) -> AppConfig:
    """Let an operator raise the pool and the ceilings without a config file."""

    budgets: dict[str, object] = {}
    model: dict[str, object] = {}
    workers = os.environ.get("SILENTBLUE_WORKERS", "").strip()
    units = os.environ.get("SILENTBLUE_MAX_UNITS", "").strip()
    calls = str(max_calls) if max_calls is not None else os.environ.get("SILENTBLUE_MAX_CALLS", "").strip()
    cost = os.environ.get("SILENTBLUE_MAX_COST_USD", "").strip()
    try:
        if workers:
            budgets["workers"] = int(workers)
        if units:
            budgets["max_units"] = int(units)
        if calls:
            model["max_calls"] = int(calls)
        if cost:
            budgets["max_cost_usd"] = float(cost)
    except ValueError as exc:
        raise UsageError("SILENTBLUE_WORKERS, MAX_UNITS, MAX_CALLS, and MAX_COST_USD must be numbers") from exc
    updated = config
    # model_copy skips validation, so check overrides against the config file's limits.
    try:
        if budgets:
            checked = type(updated.budgets).model_validate({**updated.budgets.model_dump(), **budgets})
            updated = updated.model_copy(update={"budgets": checked})
        if model:
            checked_model = type(updated.model).model_validate({**updated.model.model_dump(), **model})
            updated = updated.model_copy(update={"model": checked_model})
    except ValidationError as exc:
        names = {"workers": "SILENTBLUE_WORKERS", "max_units": "SILENTBLUE_MAX_UNITS",
                 "max_calls": "SILENTBLUE_MAX_CALLS", "max_cost_usd": "SILENTBLUE_MAX_COST_USD"}
        error = exc.errors()[0]
        field_name = str(error["loc"][0]) if error["loc"] else ""
        raise UsageError(f"{names.get(field_name, field_name)}: {error['msg']}") from None
    return updated


def _advisory_failure(note: str) -> str:
    detail = note.strip() or "The advisory check did not complete."
    if detail.startswith("The advisory check"):
        return detail
    return f"The advisory check did not complete. {detail}"


def _previous_report(
    root: Path,
    dirname: str,
    *,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> FinalReport | None:
    """Load the report a new opening scan may keep advisory rows from."""

    try:
        path = report_dir_for(root, dirname, output_dir=output_dir, cwd=cwd) / "findings.json"
    except UsageError:
        return None
    if is_reparse_point(path) or not path.is_file():
        return None
    try:
        return FinalReport.model_validate_json(path.read_text(encoding="utf-8"))
    except ValueError:
        return None


def _apply_verify_setting(config: AppConfig, flag: str | bool | None) -> AppConfig:
    raw = flag
    if raw is None:
        env = os.environ.get("SILENTBLUE_VERIFY", "").strip().lower()
        if env in {"off", "auto", "on", "true", "false", "1", "0"}:
            raw = env
    if raw is None:
        return config
    if isinstance(raw, bool):
        mode = "on" if raw else "off"
    else:
        norm = str(raw).strip().lower()
        if norm in {"on", "true", "1"}:
            mode = "on"
        elif norm in {"off", "false", "0"}:
            mode = "off"
        elif norm == "auto":
            mode = "auto"
        else:
            raise UsageError(f"verify mode must be off, auto, or on (got {raw!r})")
    return config.model_copy(update={"verify": mode})  # type: ignore[arg-type]


def _should_verify(config: AppConfig, state: RunState, outcomes: dict[str, StageOutcome]) -> bool:
    if config.verify == "off":
        return False
    if config.verify == "on":
        return True
    if config.profile != "assess":
        return False
    return outcomes.get("d4") in {"completed", "cached"} and state.refute_status == "finished"


def _run_verify_pass(
    state: RunState,
    ctx: StageContext,
    config: AppConfig,
    root: Path,
    state_root: Path,
    explicit_client: ModelClient | None,
    output_dir: Path | None,
    cwd: Path | None,
) -> RunState:
    from silentblue.assess import _threat_card
    from silentblue.verify import verify_findings, verify_model_config

    if not state.findings:
        return state
    v_model = verify_model_config(config.model)
    separate = explicit_client is None and (
        v_model.provider != config.model.provider
        or v_model.name != config.model.name
        or v_model.base_url != config.model.base_url
        or ctx.client is None
    )
    if separate:
        if not v_model.api_key.strip():
            raise UsageError("verify requires SILENTBLUE_API_KEY or SILENTBLUE_VERIFY_API_KEY")
        v_client: ModelClient = HttpModelClient(v_model)
        v_ctx = StageContext(config.model_copy(update={"model": v_model}), v_client)
        v_ctx.state_dir = state_root
        v_ctx.output_dir = output_dir
        v_ctx.cwd = cwd
        v_ctx.on_usage = ctx.on_usage
        v_ctx.on_progress = ctx.on_progress
        v_ctx.on_status = ctx.on_status
        v_ctx.stop_event = ctx.stop_event
    else:
        v_ctx = ctx
    label = f"{v_model.provider}/{v_model.name}" if v_model.name else v_model.provider
    threat_card = _threat_card(root, state_root, output_dir=output_dir, cwd=cwd)
    v_ctx.note_progress(stage="verify", units_done=0, units_total=max(len(state.findings), 1))

    def checkpoint(rows) -> None:
        kept = ctx.stamp(state.model_copy(update={"findings": rows, "verify_status": "partial"}))
        ctx.store.save_verified(kept)

    verified, summary = verify_findings(
        root,
        list(state.findings),
        v_ctx,
        scope=state.scope,
        threat_card=threat_card,
        model_label=label,
        on_checkpoint=None if separate or ctx.store is None else checkpoint,
    )
    if separate:
        ctx.absorb(v_ctx)
    state = ctx.stamp(
        state.model_copy(
            update={
                "findings": verified,
                "verify_status": summary.status,
                "verification_summary": summary,
            }
        )
    )
    if ctx.store is not None:
        ctx.store.save_verified(state)
    return state


def _prepare_model(config: AppConfig) -> AppConfig:
    """Fill an empty assess/verify credential from the environment without writing it down."""

    if config.profile != "assess" and config.verify != "on":
        return config
    return config.model_copy(update={"model": configured_model(config.model)})


def _release_gate(report: FinalReport) -> str:
    """Fail a finished scan when the review is unread or a product gap is open.

    Test secrets, specimens, and docs stay on the report and do not fail this gate.
    """

    reasons: list[str] = []
    if report.metrics.model_review == "incomplete":
        reasons.append("model review incomplete")
    gaps = [finding for finding in report.findings if product_gap(finding)]
    product = len(gaps)
    if product:
        noun = "product gap" if product == 1 else "product gaps"
        unchecked = sum(1 for f in gaps if f.origin == "assessment" and f.verification is None)
        tail = f" ({unchecked} unchecked model findings)" if unchecked else ""
        reasons.append(f"{product} {noun}{tail}")
    if not reasons:
        return ""
    return "release gate: " + "; ".join(reasons)


def _assess_outcome(report: FinalReport, ctx: StageContext) -> str:
    """Say whether the model ran and why new gaps were kept or dropped."""

    added = sum(1 for finding in report.findings if finding.origin == "assessment")
    counts: dict[str, int] = {}
    for item in report.dropped:
        counts[item.reason] = counts.get(item.reason, 0) + 1
    dropped = ", ".join(f"{reason} {counts[reason]}" for reason in sorted(counts))
    failed = list(ctx.call_failures)
    made = ctx.model_calls - ctx.resumed_calls
    if made == 0 and not failed:
        head = "The model was not called"
    elif ctx.answered_calls == 0 and failed:
        head = f"{_counted(len(failed))} failed: {_unique(failed)}"
    elif ctx.answered_calls == 0:
        head = "The model ran and returned no token counts"
    else:
        head = f"{_counted(ctx.answered_calls)} returned tokens"
        if failed:
            head = f"{head}; {_counted(len(failed))} failed: {_unique(failed)}"
    sentence = f"{head}; assessment gaps added: {added}"
    if dropped:
        sentence = f"{sentence}; dropped: {dropped}"
    if ctx.budget_exhausted:
        sentence = f"{sentence}; the call budget stopped further calls"
    if report.metrics.model_review == "incomplete":
        sentence = (
            f"{sentence}; model review incomplete: "
            f"{report.metrics.model_paths_read} of {report.metrics.model_paths} list paths"
        )
    return sentence


def _counted(count: int) -> str:
    noun = "call" if count == 1 else "calls"
    return f"{count} {noun}"


def _unique(reasons: list[str]) -> str:
    counts: dict[str, int] = {}
    for reason in reasons:
        counts[reason] = counts.get(reason, 0) + 1
    if len(counts) == 1:
        return reasons[0]
    return ", ".join(f"{reason} {count}" for reason, count in counts.items())


def _attach_cost(state: RunState, config: AppConfig, ctx: StageContext) -> RunState:
    from silentblue.budget import plan_assess, plan_verify

    source_files = 0
    if state.scope is not None:
        source_files = sum(1 for item in state.scope.files if is_source_path(item.path, item.language))
    before = state.model_copy(update={"findings": [f.model_copy(update={"verification": None}) for f in state.findings]})
    estimate = None
    try:
        if state.scope is not None and config.profile == "assess":
            estimate = plan_assess(Path(state.repo), state.scope, config, ctx.state_dir, output_dir=ctx.output_dir,
                                   cwd=ctx.cwd, after=before).estimate()
            if ctx.model_calls > ctx.resumed_calls:
                _remember_usage(state, config, ctx, ctx.state_dir)
        elif state.scope is not None and config.verify == "on":
            estimate = plan_verify(Path(state.repo), state.scope, config, ctx.state_dir, before.findings).estimate()
    except Exception:  # an estimate must never cost a finished scan its report
        logger.warning("budget estimate failed", exc_info=True)
    if estimate is None:
        estimate = estimate_spend(
            profile=config.profile, source_files=source_files, review_files=len(state.review_paths) or source_files,
            max_calls=config.model.max_calls,
            max_units=config.budgets.max_units, max_files_per_unit=config.budgets.max_files_per_unit,
            max_excerpt_bytes=config.budgets.max_excerpt_bytes, provider=config.model.provider,
            model_name=config.model.name, verify=config.verify,
        )
    return state.model_copy(
        update={
            "estimated_calls": estimate.calls,
            "estimated_input_tokens": estimate.input_tokens,
            "estimated_output_tokens": estimate.output_tokens,
            "estimated_cost_usd": estimate.cost_usd,
            "rate_known": estimate.rate_known,
            "model_provider": estimate.model_provider,
            "model_name": estimate.model_name,
        }
    )


def _model_client(config: AppConfig, client: ModelClient | None) -> ModelClient | None:
    if config.profile != "assess" and config.verify != "on":
        return None
    if client is not None:
        return client
    if config.profile != "assess" and config.verify == "on":
        from silentblue.verify import verify_model_config

        v_model = verify_model_config(config.model)
        if not v_model.api_key.strip():
            raise UsageError("verify requires SILENTBLUE_API_KEY or SILENTBLUE_VERIFY_API_KEY")
        return HttpModelClient(v_model)
    if not config.model.api_key.strip():
        raise UsageError("assess profile requires SILENTBLUE_API_KEY")
    return HttpModelClient(config.model)


def _write_manifest(
    directory: Path,
    *,
    argv: list[str],
    repo_name: str,
    run_id: str,
    profile: str,
    stop_after: str,
    exit_code: int,
    message: str,
    outcomes: dict[str, StageOutcome],
    finding_count: int,
    model_calls: int,
    findings_path: str | None,
    estimated_cost_usd: float | None = None,
    actual_cost_usd: float | None = None,
    usage_known: bool = True,
    rate_known: bool = True,
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = directory / f"run_manifest_{stamp}.json"
    suffix = 1
    while path.exists():
        path = directory / f"run_manifest_{stamp}_{suffix:02d}.json"
        suffix += 1
    payload = {
        "tool": "silentblue",
        "version": __version__,
        "argv": [redact(item) for item in argv],
        "profile": profile,
        "repo_name": repo_name,
        "run_id": run_id,
        "stop_after": stop_after,
        "exit_code": exit_code,
        "message": redact(message),
        "stages": outcomes,
        "findings": finding_count,
        "model_calls": model_calls,
        "estimated_cost_usd": estimated_cost_usd,
        "actual_cost_usd": actual_cost_usd,
        "usage_known": usage_known,
        "rate_known": rate_known,
        "report": findings_path,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path
