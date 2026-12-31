"""Second-layer evidence-first verification agent.

Runs after reachability and clustering so every model call sees the actual
role, verdict (including ``latent``), cluster size, and a bounded repository
evidence packet (``+-40`` lines, imports, and caller hits). Every dismissal,
escalation, role change, and CVSS vector passes a deterministic host gate.
"""

from __future__ import annotations

import json
import os
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from silentblue import __version__
from silentblue.access import analyze, cites_control, is_access_finding, path_for, path_packet, path_refs
from silentblue.assess import _map_work
from silentblue.cluster import assign_clusters, distribution
from silentblue.config import load_config
from silentblue.cost import actual_cost
from silentblue.envfile import load_operator_env
from silentblue.errors import SilentBlueError, UsageError
from silentblue.evidence import live_secret, placeholder_credential
from silentblue.model import HttpModelClient, ModelClient, configured_model, resolve_model
from silentblue.models import (
    FinalReport,
    Finding,
    ModelConfig,
    Role,
    ScopeResult,
    VerificationRecord,
    VerificationRef,
    VerificationSummary,
    VerifyPriority,
    VerifyResult,
    VerifyVerdict,
)
from silentblue.outcome import verify_outcome
from silentblue.paths import is_reparse_point, is_within
from silentblue.prompts import render_prompt
from silentblue.reach import _POSTURE_RULES, product_gap
from silentblue.redact import configure_logging, redact
from silentblue.roles import path_role
from silentblue.runtime import StageContext
from silentblue.supply import cvss_for, cvss_v3_score
from silentblue.workspace import report_dir_for

_CLUSTER_MIN = 4
_CLUSTER_SAMPLE = 5
_WINDOW_RADIUS = 40
_HEADER_LINES = 25
_MAX_HOPS = 1
_MAX_CONTEXT_REQS = 3
_MAX_CONTEXT_LINES = 80
_MAX_CALLERS = 5
_DISMISS_VERDICTS = frozenset({"false_positive_pattern", "false_positive_scope", "low_risk_hygiene"})
_VALID_VERDICTS = frozenset(
    {
        "confirmed_actionable",
        "confirmed_misclassified_rule",
        "escalated_from_latent",
        "low_risk_hygiene",
        "false_positive_pattern",
        "false_positive_scope",
        "needs_verification",
    }
)
_VALID_ROLES = frozenset({"product", "test", "specimen", "docs", "vendor", "generated"})
_VALID_PRIORITIES = frozenset({"P1", "P2", "P3", "none"})
_FUNC_DEF = re.compile(
    r"^\s*(?:async\s+)?(?:def|func|function)\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\("
    r"|^\s*(?:public|private|protected|internal|static|\s)+\s[\w<>\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("
    r"|^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{"
)
_POC_MARKER = re.compile(r"(?i)\b(?:union\s+select|1=1\s*--|<script>alert\(|curl\s+.*evil\.|rm\s+-rf\s+/)")
_LATENT_PRIORITY_RULES = frozenset(
    {"shell-command", "shell-enabled", "html-parsed-from-string", "sql-unparameterized", "dynamic-eval", "request-reaches-code-execution"}
)


class _RefDraft(BaseModel):
    model_config = ConfigDict(extra="ignore")

    file: str = ""
    line: int = 0
    note: str = ""


class _NeedContextDraft(BaseModel):
    model_config = ConfigDict(extra="ignore")

    file: str = ""
    start_line: int = 1
    end_line: int = 80
    symbol: str = ""


class VerifyFindingDraft(BaseModel):
    model_config = ConfigDict(extra="ignore")

    verdict: str = ""
    priority: str = ""
    actual_role: str = ""
    suggested_rule_id: str = ""
    adjacent_risk: str = ""
    proposed_cvss_vector: str = ""
    remediation_safe: bool = True
    safe_remediation: str = ""
    rationale: str = ""
    missing_context: str = ""
    defect_hint: str = ""
    evidence_refs: list[_RefDraft] = Field(default_factory=list)
    need_context: list[_NeedContextDraft] = Field(default_factory=list)


class VerifyClusterDraft(BaseModel):
    model_config = ConfigDict(extra="ignore")

    decision: str = "split_required"
    verdict: str = ""
    actual_role: str = ""
    priority: str = ""
    rationale: str = ""
    defect_hint: str = ""
    evidence_refs: list[_RefDraft] = Field(default_factory=list)


def verify_model_config(base: ModelConfig) -> ModelConfig:
    """Resolve optional ``SILENTBLUE_VERIFY_*`` overrides on top of ``base``."""

    provider = os.environ.get("SILENTBLUE_VERIFY_PROVIDER", "").strip()
    model = os.environ.get("SILENTBLUE_VERIFY_MODEL", "").strip()
    base_url = os.environ.get("SILENTBLUE_VERIFY_BASE_URL", "").strip()
    api_key = os.environ.get("SILENTBLUE_VERIFY_API_KEY", "").strip()
    updated = base.model_copy(
        update={
            "provider": provider or base.provider,
            "name": model or base.name,
            "base_url": base_url or ("" if provider and provider != base.provider else base.base_url),
            "api_key": api_key or base.api_key,
        }
    )
    return configured_model(updated)


def verify_findings(
    repo: Path,
    findings: list[Finding],
    ctx: StageContext,
    *,
    scope: ScopeResult | None = None,
    threat_card: str = "No accepted threat model.",
    model_label: str = "",
    on_checkpoint=None,
) -> tuple[list[Finding], VerificationSummary]:
    """Run two-pass verification (cluster sampling, then individual + latent audit)."""

    root = repo.expanduser().resolve()
    items = [_dismiss_placeholder(root, item) for item in findings]
    items = assign_clusters(items)
    dist = distribution(items)
    calls_before = ctx.model_calls

    if not items or ctx.client is None:
        return items, VerificationSummary(
            status="skipped" if ctx.client is None else "completed",
            model=model_label,
            distribution=dist,
        )

    scope_paths = [f.path for f in scope.files] if scope is not None else sorted({f.file for f in items})
    by_id: dict[int, Finding] = {idx: item for idx, item in enumerate(items)}
    by_cluster: dict[str, list[int]] = defaultdict(list)
    for idx, item in enumerate(items):
        if _skip_cluster(root, item):
            continue
        by_cluster[item.cluster_id].append(idx)

    clusters_evaluated = 0
    bulk_triaged = 0
    split_indices: set[int] = set()
    partial = False

    cluster_jobs = [
        (cid, indices)
        for cid, indices in sorted(by_cluster.items(), key=lambda pair: (-len(pair[1]), pair[0]))
        if len(indices) >= _CLUSTER_MIN
    ]
    # A cluster with any verdict was decided by an earlier pass; finish its members one by one.
    for _cid, indices in cluster_jobs:
        if _decided(indices, by_id):
            split_indices.update(indices)
    cluster_jobs = [job for job in cluster_jobs if job[1][0] not in split_indices]
    _note_verify_progress(
        ctx,
        stage="verify clusters",
        done=0,
        total=max(len(cluster_jobs), 1),
        detail=f"0/{len(cluster_jobs)} clusters",
    )

    # Pass 1: high-volume cluster triage.
    for job_index, (cid, indices) in enumerate(cluster_jobs, start=1):
        if ctx.should_stop():
            partial = True
            break
        clusters_evaluated += 1
        _note_verify_progress(
            ctx,
            stage="verify clusters",
            done=job_index - 1,
            total=len(cluster_jobs),
            detail=f"cluster {job_index}/{len(cluster_jobs)} ({len(indices)} findings)",
        )
        sample_idxs = _sample_cluster(indices, by_id, _CLUSTER_SAMPLE)
        record, decision = _verify_cluster(
            root,
            cid,
            indices,
            sample_idxs,
            by_id,
            scope_paths,
            dist[:15],
            ctx,
        )
        if decision in {"bulk_dismiss", "bulk_confirm"} and record is not None:
            for idx in indices:
                by_id[idx] = _apply_record(root, by_id[idx], record)
            bulk_triaged += len(indices)
        else:
            split_indices.update(indices)
        _note_verify_progress(
            ctx,
            stage="verify clusters",
            done=job_index,
            total=len(cluster_jobs),
            detail=f"cluster {job_index}/{len(cluster_jobs)} {decision}",
        )

    # Pass 2: individual first-party rows + latent audit + split leftovers.
    queue: list[tuple[int, int]] = []
    for idx, item in by_id.items():
        if item.verification is not None:
            continue
        if not _eligible_individual(item, idx in split_indices):
            continue
        queue.append((_queue_rank(item), idx))
    queue.sort()
    target_indices = [idx for _rank, idx in queue]
    individual_done = 0
    _note_verify_progress(
        ctx,
        stage="verify findings",
        done=0,
        total=max(len(target_indices), 1),
        detail=f"0/{len(target_indices)} findings",
    )

    def worker(idx: int) -> tuple[int, Finding | None, bool]:
        if ctx.should_stop():
            return idx, None, True
        updated, stopped = _verify_one(root, by_id[idx], scope_paths, threat_card, ctx)
        return idx, updated, stopped

    for idx, updated, stopped in _map_work(ctx, target_indices, worker):
        if stopped:
            partial = True
        if updated is not None:
            by_id[idx] = updated
        individual_done += 1
        if on_checkpoint is not None and individual_done % 20 == 0:
            on_checkpoint([by_id[i] for i in range(len(items))])
        finding = by_id.get(idx)
        label = f"{finding.file}:{finding.line}" if finding is not None else f"#{idx}"
        step = max(1, len(target_indices) // 20) if target_indices else 1
        announce = individual_done == 1 or individual_done == len(target_indices) or individual_done % step == 0
        _note_verify_progress(
            ctx,
            stage="verify findings",
            done=individual_done,
            total=len(target_indices),
            detail=f"{individual_done}/{len(target_indices)}  {label}",
            announce=announce,
        )

    if any(by_id[idx].verification is None for idx in target_indices) and ctx.should_stop():
        partial = True

    final = [by_id[idx] for idx in range(len(items))]
    summary = _build_summary(
        final,
        dist=dist,
        status="partial" if partial else "completed",
        model=model_label,
        clusters_evaluated=clusters_evaluated,
        bulk_triaged=bulk_triaged,
        calls=max(0, ctx.model_calls - calls_before),
    )
    _note_verify_progress(
        ctx,
        stage="verify done",
        done=summary.reviewed,
        total=max(len(items), 1),
        detail=f"{summary.status}  {summary.reviewed} reviewed  {summary.calls} calls",
    )
    return final, summary


def verify_workload(repo: Path, findings: list[Finding]) -> tuple[int, int, int]:
    """Calls ``verify_findings`` makes: (clusters, single findings, clustered product findings).

    The last group is checked one by one only when its cluster is split.
    """

    items = assign_clusters(list(findings))
    by_id = dict(enumerate(items))
    by_cluster: dict[str, list[int]] = defaultdict(list)
    for idx, item in enumerate(items):
        if not _skip_cluster(repo, item):
            by_cluster[item.cluster_id].append(idx)
    every = [g for g in by_cluster.values() if len(g) >= _CLUSTER_MIN]
    groups = [g for g in every if not _decided(g, by_id)]
    decided = {idx for g in every if _decided(g, by_id) for idx in g}
    clustered = {idx for g in groups for idx in g}
    single = split = 0
    for idx, item in enumerate(items):
        if idx in decided:
            single += item.verification is None and _eligible_individual(item, True)
        elif item.verification is None and _eligible_individual(item, False):
            if idx in clustered:
                split += 1
            else:
                single += 1
    return len(groups), single, split


def _calls_needed(root: Path, scope, config, state_root: Path, findings: list[Finding]) -> int:
    from silentblue.budget import plan_verify

    try:
        return plan_verify(root, scope, config, state_root, findings).recommended
    except Exception:
        return 0


def _decided(indices: list[int], by_id: dict[int, Finding]) -> bool:
    return any(by_id[idx].verification is not None for idx in indices)


def _note_verify_progress(
    ctx: StageContext,
    *,
    stage: str,
    done: int,
    total: int,
    detail: str = "",
    announce: bool = True,
) -> None:
    """Publish verify progress for /status and the session live line."""

    ctx.note_progress(
        stage=stage,
        units_done=done,
        units_total=total,
        model_calls=ctx.model_calls,
        detail=detail,
    )
    if announce and detail:
        ctx.note_status(f"verify {detail}")


def build_packet(
    repo: Path,
    finding: Finding,
    scope_paths: list[str],
    *,
    extra_refs: list[_NeedContextDraft] | tuple[_NeedContextDraft, ...] = (),
    max_bytes: int = 12_000,
    radius: int = _WINDOW_RADIUS,
) -> tuple[str, set[tuple[str, int]]]:
    """Assemble a bounded, redacted evidence packet and the exact set of shown ``(file, line)``."""

    shown: set[tuple[str, int]] = set()
    sections: list[str] = []
    portable = finding.file.replace("\\", "/")
    lines = _read_lines(repo, portable)
    if is_access_finding(finding) and lines is not None:
        lead, lead_shown = _access_sections(repo, finding, scope_paths, max_bytes // 2)
        if lead:
            sections.append(lead)
            shown |= lead_shown
            radius = min(radius, 20)
    func_name = ""
    if lines is not None:
        start = max(1, finding.line - radius)
        end = min(len(lines), finding.line + radius)
        if start > 1:
            hdr_end = min(_HEADER_LINES, start - 1)
            sections.append(_format_block(portable, lines, 1, hdr_end, shown, label="header"))
        sections.append(_format_block(portable, lines, start, end, shown, label="context", mark=finding.line))
        func_name = _enclosing_func(lines, finding.line)
    else:
        sections.append(f"[{portable}: unreadable]")

    if func_name and scope_paths:
        callers = _find_callers(repo, func_name, scope_paths, skip_file=portable, limit=_MAX_CALLERS)
        if callers:
            caller_lines: list[str] = []
            for cfile, cline, ctext in callers:
                shown.add((cfile, cline))
                caller_lines.append(f"{cfile}:{cline}|{redact(ctext)[:200]}")
            sections.append(f"--- callers of {func_name} ---\n" + "\n".join(caller_lines))
        else:
            sections.append(f"--- callers of {func_name} ---\n(none found in scanned files)")

    for req in list(extra_refs)[:_MAX_CONTEXT_REQS]:
        target_file = req.file.replace("\\", "/").lstrip("./")
        if not target_file:
            continue
        target_lines = _read_lines(repo, target_file)
        if target_lines is None:
            continue
        if req.symbol.strip() and req.start_line == 1 and req.end_line == 80:
            hits = _find_symbol_line(target_lines, req.symbol.strip())
            if hits is not None:
                s = max(1, hits - 15)
                e = min(len(target_lines), hits + 45)
            else:
                s, e = 1, min(len(target_lines), _MAX_CONTEXT_LINES)
        else:
            s = max(1, min(req.start_line, len(target_lines)))
            e = min(len(target_lines), max(s, min(req.end_line, s + _MAX_CONTEXT_LINES - 1)))
        sections.append(_format_block(target_file, target_lines, s, e, shown, label="requested"))

    text = "\n\n".join(sections)
    if len(text) > max_bytes:
        text = text[:max_bytes] + "\n... (packet truncated)"
    return text, shown


def _access_sections(repo: Path, finding: Finding, scope_paths: list[str], budget: int) -> tuple[str, set[tuple[str, int]]]:
    """The request path behind an access-control finding, including callback registrations."""

    refs = path_refs(finding.description)
    files = sorted({*scope_paths, finding.file, *(f for f, _ in refs)})
    result = analyze(repo, files)
    item = path_for(result, finding.file, finding.line)
    if item is not None:
        packet, shown = path_packet(result, item, max(3000, budget))
        return f"--- request path ---\n{packet}", shown
    shown = set()
    blocks = []
    for file, line in refs[:5]:
        lines = _read_lines(repo, file)
        if lines and 1 <= line <= len(lines):
            blocks.append(_format_block(file, lines, max(1, line - 5), min(len(lines), line + 15), shown, label="request path"))
    return "\n\n".join(blocks), shown


def run_verify(
    *,
    repo: Path,
    findings: Path | None = None,
    config_path: Path | None = None,
    state_dir: Path | None = None,
    output_dir: Path | None = None,
    cwd: Path | None = None,
    formats: set[str] | list[str] | None = None,
    client: ModelClient | None = None,
    on_status=None,
    on_progress=None,
    on_usage=None,
    stop_event=None,
    max_calls: int | None = None,
) -> VerifyResult:
    """Verify an existing ``findings.json`` and rewrite reports with verification output."""

    from silentblue.assess import _threat_card
    from silentblue.report import parse_formats, write_report
    from silentblue.runner import _apply_budget_env, _require_repo, resolve_state_dir
    from silentblue.scope import collect_scope

    configure_logging()
    work = cwd or Path.cwd()
    try:
        root = _require_repo(repo)
        load_operator_env(root, work)
        config = _apply_budget_env(load_config(config_path, work, root, "assess"), max_calls=max_calls)
        config = config.model_copy(update={"verify": "on"})
        v_model = verify_model_config(config.model)
        config = config.model_copy(update={"model": v_model})
        state_root = resolve_state_dir(state_dir, root)
        if findings is not None:
            src = findings.expanduser()
            if is_reparse_point(src):
                raise UsageError("findings path must not be a symlink or junction")
            resolved_src = src.resolve()
            if is_within(root, resolved_src):
                raise UsageError("findings path must be outside the repository")
            findings_path = resolved_src
        else:
            findings_path = report_dir_for(root, config.output.dirname, output_dir=output_dir, cwd=work) / "findings.json"
        if not findings_path.is_file():
            raise UsageError(f"findings report not found: {findings_path}")
        report = FinalReport.model_validate_json(findings_path.read_text(encoding="utf-8"))
        active_client = client
        if active_client is None:
            if not v_model.api_key.strip():
                raise UsageError("verify requires SILENTBLUE_API_KEY or SILENTBLUE_VERIFY_API_KEY")
            active_client = HttpModelClient(v_model)
        resolved_spec = resolve_model(v_model)
        model_label = f"{resolved_spec.provider}/{resolved_spec.name}" if resolved_spec.name else resolved_spec.provider
        scope = collect_scope(root, config.scope, extra_exclude_dirs={config.output.dirname})
        threat_card = _threat_card(root, state_root, output_dir=output_dir, cwd=work)
        ctx = StageContext(config, active_client)
        ctx.state_dir = state_root
        ctx.output_dir = output_dir
        ctx.cwd = work
        ctx.on_status = on_status
        ctx.on_progress = on_progress
        ctx.on_usage = on_usage
        ctx.stop_event = stop_event
        if on_status is not None:
            on_status(f"verify start  {len(report.findings)} findings")
        verified_findings, summary = verify_findings(
            root,
            list(report.findings),
            ctx,
            scope=scope,
            threat_card=threat_card,
            model_label=model_label,
        )
        from silentblue.budget import overloaded, record_history

        if overloaded(ctx.call_failures, ctx.model_calls):
            from silentblue.runner import _budget_config

            main = _budget_config(root, config_path, work).model
            record_history(state_root, root, model=f"{main.provider}/{main.name}",
                           workers=config.budgets.workers, overloaded=True)
        now = datetime.now(timezone.utc)
        new_calls = report.metrics.model_calls + ctx.model_calls
        new_in = report.metrics.input_tokens + ctx.input_tokens
        new_out = report.metrics.output_tokens + ctx.output_tokens
        usage_known = report.metrics.usage_known and ctx.usage_known
        cost_val, rate_known = actual_cost(
            ctx.input_tokens,
            ctx.output_tokens,
            provider=resolved_spec.provider,
            model_name=resolved_spec.name,
            usage_known=ctx.usage_known,
            made_calls=ctx.model_calls > 0,
            spent_usd=ctx.spent(),
        )
        updated_metrics = report.metrics.model_copy(
            update={
                "model_calls": new_calls,
                "input_tokens": new_in,
                "output_tokens": new_out,
                "usage_known": usage_known,
            }
        )
        updated_report = report.model_copy(
            update={
                "schema_version": "1.2",
                "version": __version__,
                "findings": verified_findings,
                "metrics": updated_metrics,
                "verification_summary": summary,
            }
        )
        selected = set(formats) if formats is not None else parse_formats("json,md,sarif,html,pdf")
        out_path = write_report(
            updated_report,
            root,
            config.output.dirname,
            now,
            formats=selected,
            output_dir=output_dir,
            cwd=work,
        )
        open_gaps = sum(1 for f in verified_findings if product_gap(f))
        msg = (
            f"verified {summary.reviewed} findings ({summary.clusters_evaluated} clusters, "
            f"{summary.bulk_triaged} bulk-triaged, {summary.dismissed} dismissed, "
            f"{summary.escalated_from_latent} escalated from latent); "
            f"release gate: {open_gaps} product {'gap' if open_gaps == 1 else 'gaps'}"
        )
        exit_code = 1 if (open_gaps > 0 or summary.status == "partial") else 0
        shared = dict(
            status=summary.status,
            dismissed=summary.dismissed,
            call_failures=list(ctx.call_failures),
            budget_exhausted=ctx.budget_exhausted or ctx.cost_cap_hit() is not None,
            cost_cap=ctx.cost_cap_hit(),
            owner_stopped=stop_event is not None and stop_event.is_set(),
            workers=config.budgets.workers,
            max_calls=config.model.max_calls,
            repo=str(root),
            calls_needed=_calls_needed(root, scope, config, state_root, verified_findings) if summary.status == "partial" else 0,
        )
        return VerifyResult(
            exit_code=exit_code,
            message=msg,
            outcome=verify_outcome(report.findings, verified_findings, surface="session", **shared),
            outcome_cli=verify_outcome(report.findings, verified_findings, surface="cli", **shared),
            finding_count=len(verified_findings),
            product_gaps=open_gaps,
            model_calls=ctx.model_calls,
            findings_path=str(out_path),
            actual_cost_usd=cost_val,
            usage_known=ctx.usage_known,
            rate_known=rate_known,
        )
    except SilentBlueError as exc:
        return VerifyResult(exit_code=exc.exit_code, message=str(exc))


def _secretish(finding: Finding) -> bool:
    text = f"{finding.rule_id} {finding.control_family} {finding.category} {finding.title}".lower()
    return any(
        word in text
        for word in (
            "secret",
            "api key",
            "api_key",
            "apikey",
            "credential",
            "password",
            "token",
            "webhook",
            "url",
            "endpoint",
        )
    )


def _dismiss_placeholder(repo: Path, finding: Finding) -> Finding:
    """Close a stand-in credential without a model call."""

    if finding.verification is not None or not _secretish(finding):
        return finding
    lines = _read_lines(repo, finding.file)
    line = ""
    if lines and 1 <= finding.line <= len(lines):
        line = lines[finding.line - 1]
    elif finding.snippet:
        line = finding.snippet
    if not placeholder_credential(line):
        return finding
    record = VerificationRecord(
        verdict="false_positive_pattern",
        rationale="The cited line assigns a placeholder credential, not a live secret.",
        evidence_refs=[VerificationRef(file=finding.file, line=finding.line, note="placeholder")],
    )
    return finding.model_copy(update={"verification": record})


def _skip_cluster(repo: Path, item: Finding) -> bool:
    if item.verification is not None and item.verification.verdict == "false_positive_pattern":
        return True
    if item.rule_id == "dependency-vulnerable":
        return True
    if (item.role or path_role(item.file)) == "specimen":
        return True
    if is_access_finding(item) and (item.role or path_role(item.file)) in {"", "product"}:
        return True  # each request path has its own controls
    if item.rule_id == "hardcoded-secret" and _is_live_secret_at(repo, item):
        return True
    return False


def _eligible_individual(item: Finding, from_split: bool) -> bool:
    if item.rule_id == "dependency-vulnerable":
        return False
    role = item.role or path_role(item.file)
    if role == "specimen":
        return False
    if from_split:
        return True
    if role not in {"", "product"}:
        return False
    if item.verdict in {"hygiene", "already_clear"}:
        return False
    return True


def _queue_rank(item: Finding) -> tuple[int, str, int]:
    if item.verdict != "latent":
        return (0, item.file, item.line)
    # Audit non-Python and high-signal latent rows first.
    non_py = 0 if not item.file.endswith(".py") else 1
    posture = 0 if (item.rule_id in _POSTURE_RULES or item.rule_id in _LATENT_PRIORITY_RULES) else 1
    return (1 + non_py + posture, item.file, item.line)


def _sample_cluster(indices: list[int], by_id: dict[int, Finding], limit: int) -> list[int]:
    if len(indices) <= limit:
        return list(indices)
    seen_files: set[str] = set()
    picked: list[int] = []
    for idx in indices:
        f = by_id[idx].file
        if f not in seen_files:
            seen_files.add(f)
            picked.append(idx)
            if len(picked) >= limit:
                return picked
    for idx in indices:
        if idx not in picked:
            picked.append(idx)
            if len(picked) >= limit:
                break
    return picked


def _verify_cluster(
    repo: Path,
    cluster_id: str,
    indices: list[int],
    sample_idxs: list[int],
    by_id: dict[int, Finding],
    scope_paths: list[str],
    dist_slice: list[dict[str, object]],
    ctx: StageContext,
) -> tuple[VerificationRecord | None, str]:
    shown: set[tuple[str, int]] = set()
    blocks: list[str] = []
    for idx in sample_idxs:
        item = by_id[idx]
        pkt, pkt_shown = build_packet(
            repo,
            item,
            scope_paths,
            max_bytes=3500,
            radius=15,
        )
        shown.update(pkt_shown)
        blocks.append(f"=== SAMPLE {item.case_id or idx} ({item.file}:{item.line}) ===\n{pkt}")
    first = by_id[indices[0]]
    cluster_meta = {
        "cluster_id": cluster_id,
        "cluster_key": first.cluster_key,
        "rule_id": first.rule_id,
        "role": first.role or path_role(first.file),
        "member_count": len(indices),
        "sample_count": len(sample_idxs),
        "distinct_files": len({by_id[i].file for i in indices}),
    }
    system, user = render_prompt(
        "verify-cluster",
        repo=repo,
        distribution_json=json.dumps(dist_slice, indent=2),
        cluster_json=json.dumps(cluster_meta, indent=2),
        samples_packet="\n\n".join(blocks),
    )
    ctx.note_status(
        f"cluster {cluster_id}  {len(indices)} findings  sample {len(sample_idxs)}"
    )
    raw = ctx.complete(system, user)
    if raw is None:
        return None, "split_required"
    data = _parse_json(raw)
    if not isinstance(data, dict):
        return None, "split_required"
    try:
        draft = VerifyClusterDraft.model_validate(data)
    except ValidationError:
        return None, "split_required"
    decision = draft.decision.strip().lower()
    verdict = draft.verdict.strip().lower()
    if decision not in {"bulk_dismiss", "bulk_confirm"} or verdict not in _VALID_VERDICTS:
        return None, "split_required"
    if decision == "bulk_dismiss" and verdict not in _DISMISS_VERDICTS:
        return None, "split_required"
    if decision == "bulk_confirm" and verdict != "confirmed_actionable":
        return None, "split_required"
    refs = _filter_refs(repo, draft.evidence_refs, shown)
    if not refs:
        return None, "split_required"
    role = _clean_role(draft.actual_role)
    prio = _clean_priority(draft.priority)
    record = VerificationRecord(
        verdict=verdict,  # type: ignore[arg-type]
        priority=prio,
        actual_role=role,
        rationale=redact(draft.rationale.strip())[:500],
        defect_hint=redact(draft.defect_hint.strip())[:240],
        via_cluster=cluster_id,
        evidence_refs=refs,
    )
    return record, decision


def _verify_one(
    repo: Path,
    finding: Finding,
    scope_paths: list[str],
    threat_card: str,
    ctx: StageContext,
) -> tuple[Finding | None, bool]:
    extra: list[_NeedContextDraft] = []
    shown: set[tuple[str, int]] = set()
    draft: VerifyFindingDraft | None = None
    legacy_keep = False
    where = f"{finding.file}:{finding.line}"
    for hop in range(_MAX_HOPS + 1):
        if ctx.should_stop():
            return None, True
        ctx.note_progress(
            detail=f"building packet  {where}" + (f"  hop {hop}" if hop else ""),
            model_calls=ctx.model_calls,
        )
        ctx.note_status(f"building packet  {where}" + (f"  hop {hop}" if hop else ""))
        packet, shown = build_packet(
            repo,
            finding,
            scope_paths,
            extra_refs=extra,
            max_bytes=max(14000 if is_access_finding(finding) else 8000, ctx.config.budgets.max_excerpt_bytes),
        )
        hypothesis = {
            "case_id": finding.case_id,
            "rule_id": finding.rule_id,
            "control_family": finding.control_family,
            "role": finding.role or path_role(finding.file),
            "verdict": finding.verdict,
            "severity": finding.severity,
            "cvss_score": finding.cvss_score,
            "cvss_vector": finding.cvss_vector,
            "file": finding.file,
            "line": finding.line,
            "title": finding.title,
            "description": finding.description[:1500],
            "snippet": finding.snippet,
            "cluster_id": finding.cluster_id,
            "remediation": finding.remediation[:600],
        }
        system, user = render_prompt(
            "verify-finding",
            repo=repo,
            hop=hop,
            max_hops=_MAX_HOPS,
            threat_card=threat_card,
            finding_json=json.dumps(hypothesis, indent=2),
            evidence_packet=packet,
        )
        raw = ctx.complete(system, user)
        if raw is None:
            stopped = bool(getattr(ctx._local, "refused", False) or ctx.budget_exhausted or ctx.should_stop())
            return None, stopped
        data = _parse_json(raw)
        if not isinstance(data, dict):
            return None, False
        if "verdict" not in data and (data.get("keep") is True or "observations" in data):
            legacy_keep = True
            break
        try:
            draft = VerifyFindingDraft.model_validate(data)
        except ValidationError:
            return None, False
        if draft.need_context and hop < _MAX_HOPS and not ctx.should_stop():
            extra = list(draft.need_context)[:_MAX_CONTEXT_REQS]
            continue
        break

    if legacy_keep or draft is None:
        record = VerificationRecord(
            verdict="needs_verification",
            priority="P2" if finding.severity in {"critical", "high"} else "P3",
            rationale="Kept open without a structured verification verdict.",
        )
        return finding.model_copy(update={"verification": record}), False

    record = _gate_draft(repo, finding, draft, shown)
    return _apply_record(repo, finding, record), False


def _gate_draft(
    repo: Path,
    finding: Finding,
    draft: VerifyFindingDraft,
    shown: set[tuple[str, int]],
) -> VerificationRecord:
    verdict = draft.verdict.strip().lower()
    if verdict not in _VALID_VERDICTS:
        verdict = "needs_verification"
    refs = _filter_refs(repo, draft.evidence_refs, shown)
    rationale = redact(draft.rationale.strip())[:600]
    missing = redact(draft.missing_context.strip())[:300]

    # Never dismiss a live credential.
    if finding.rule_id == "hardcoded-secret" and _is_live_secret_at(repo, finding):
        if verdict in _DISMISS_VERDICTS:
            verdict = "confirmed_actionable"
            rationale = (rationale + " (Host gate: live credential cannot be dismissed.)").strip()

    # Dismissals and latent escalations require at least one verified evidence_ref in the shown packet.
    if (verdict in _DISMISS_VERDICTS or verdict == "escalated_from_latent") and not refs:
        verdict = "needs_verification"
        missing = missing or "Verifier cited no verified file:line from the supplied evidence packet."

    if verdict in {"false_positive_pattern", "low_risk_hygiene"} and is_access_finding(finding):
        if not any(cites_control(repo, finding, ref.file, ref.line) for ref in refs):
            verdict = "needs_verification"
            missing = missing or "Dismissing an access-control finding needs a cited line that enforces the control."

    # Validate optional CVSS:3.1 vector deterministically; discard invalid vectors.
    vector = draft.proposed_cvss_vector.strip()
    if vector and cvss_v3_score(vector) is None:
        vector = ""

    # Block exploit payloads in safe_remediation.
    safe_rem = redact(draft.safe_remediation.strip())[:2000]
    if safe_rem and _POC_MARKER.search(safe_rem):
        safe_rem = ""

    role = _clean_role(draft.actual_role) if refs else ""
    priority = _clean_priority(draft.priority)
    if not priority:
        priority = "none" if verdict in _DISMISS_VERDICTS else ("P1" if finding.severity == "critical" else "P2")

    return VerificationRecord(
        verdict=verdict,  # type: ignore[arg-type]
        priority=priority,
        actual_role=role,
        suggested_rule_id=draft.suggested_rule_id.strip()[:80],
        adjacent_risk=redact(draft.adjacent_risk.strip())[:300],
        proposed_cvss_vector=vector,
        remediation_safe=bool(draft.remediation_safe),
        safe_remediation=safe_rem,
        rationale=rationale,
        missing_context=missing,
        defect_hint=redact(draft.defect_hint.strip())[:240],
        evidence_refs=refs,
    )


def _apply_record(repo: Path, finding: Finding, record: VerificationRecord) -> Finding:
    updates: dict[str, object] = {"verification": record}
    if record.actual_role and record.actual_role != finding.role:
        if not (finding.rule_id == "hardcoded-secret" and _is_live_secret_at(repo, finding)):
            updates["role"] = record.actual_role
    if record.verdict == "escalated_from_latent" and finding.verdict == "latent":
        updates["verdict"] = "confirmed"
        chosen = None
        if record.proposed_cvss_vector:
            score = cvss_v3_score(record.proposed_cvss_vector)
            if score is not None:
                chosen = (score, record.proposed_cvss_vector)
        if chosen is None:
            chosen = cvss_for(finding.rule_id, "medium")
        if chosen is not None:
            score, vec = chosen
            updates["cvss_score"] = score
            updates["cvss_vector"] = vec
            updates["cvss_version"] = "3.1"
            updates["severity"] = _band_severity(score)
    elif record.proposed_cvss_vector and finding.verdict not in {"latent", "hygiene"}:
        score = cvss_v3_score(record.proposed_cvss_vector)
        if score is not None:
            updates["cvss_score"] = score
            updates["cvss_vector"] = record.proposed_cvss_vector
            updates["cvss_version"] = "3.1"
    if not record.remediation_safe and record.safe_remediation:
        updates["remediation"] = record.safe_remediation
    return finding.model_copy(update=updates)


def _build_summary(
    findings: list[Finding],
    *,
    dist: list[dict[str, object]],
    status: str,
    model: str,
    clusters_evaluated: int,
    bulk_triaged: int,
    calls: int,
) -> VerificationSummary:
    reviewed = 0
    escalated = 0
    dismissed = 0
    needs = 0
    by_rule: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "actionable": 0, "escalated": 0, "dismissed": 0, "needs_verification": 0}
    )
    hints: dict[tuple[str, str], int] = defaultdict(int)
    for item in findings:
        bucket = by_rule[item.rule_id]
        bucket["total"] += 1
        rec = item.verification
        if rec is None:
            continue
        reviewed += 1
        if rec.verdict in {"confirmed_actionable", "confirmed_misclassified_rule"}:
            bucket["actionable"] += 1
        elif rec.verdict == "escalated_from_latent":
            bucket["escalated"] += 1
            escalated += 1
        elif rec.verdict in _DISMISS_VERDICTS:
            bucket["dismissed"] += 1
            dismissed += 1
        else:
            bucket["needs_verification"] += 1
            needs += 1
        if rec.defect_hint:
            hints[(item.rule_id, rec.defect_hint)] += 1
    rule_signal = [
        {"rule_id": rule, **counts}
        for rule, counts in sorted(by_rule.items(), key=lambda pair: (-pair[1]["total"], pair[0]))
    ]
    defect_hints = [
        {"rule_id": rule, "hint": hint, "count": count}
        for (rule, hint), count in sorted(hints.items(), key=lambda pair: (-pair[1], pair[0]))[:25]
    ]
    return VerificationSummary(
        status=status,  # type: ignore[arg-type]
        model=model,
        reviewed=reviewed,
        bulk_triaged=bulk_triaged,
        clusters_evaluated=clusters_evaluated,
        escalated_from_latent=escalated,
        dismissed=dismissed,
        needs_verification=needs,
        calls=calls,
        distribution=dist,
        rule_signal=rule_signal,
        defect_hints=defect_hints,
    )


def _filter_refs(repo: Path, refs: list[_RefDraft], shown: set[tuple[str, int]]) -> list[VerificationRef]:
    kept: list[VerificationRef] = []
    seen: set[tuple[str, int]] = set()
    for ref in refs:
        portable = ref.file.replace("\\", "/").lstrip("./")
        if not portable or ref.line < 1:
            continue
        if (portable, ref.line) not in shown or (portable, ref.line) in seen:
            continue
        target = repo / portable
        if not is_within(repo, target) or is_reparse_point(target):
            continue
        seen.add((portable, ref.line))
        kept.append(VerificationRef(file=portable, line=ref.line, note=redact(ref.note.strip())[:160]))
    return kept


def _is_live_secret_at(repo: Path, finding: Finding) -> bool:
    if live_secret(finding.snippet or ""):
        return True
    lines = _read_lines(repo, finding.file)
    if lines and 1 <= finding.line <= len(lines):
        return live_secret(lines[finding.line - 1])
    return False


def _read_lines(repo: Path, relative: str) -> list[str] | None:
    target = repo / relative
    if not is_within(repo, target) or is_reparse_point(target) or not target.is_file():
        return None
    try:
        raw = target.read_bytes()[:400_000]
    except OSError:
        return None
    if b"\0" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace").splitlines()


def _format_block(
    portable: str,
    lines: list[str],
    start: int,
    end: int,
    shown: set[tuple[str, int]],
    *,
    label: str,
    mark: int = 0,
) -> str:
    out = [f"--- {portable}:{start}-{end} ({label}) ---"]
    for num in range(start, end + 1):
        shown.add((portable, num))
        prefix = ">" if num == mark else " "
        out.append(f"{prefix}{num:5d}|{redact(lines[num - 1])[:240]}")
    return "\n".join(out)


def _enclosing_func(lines: list[str], line_no: int) -> str:
    for idx in range(min(line_no - 1, len(lines) - 1), max(-1, line_no - 60), -1):
        match = _FUNC_DEF.match(lines[idx])
        if match is not None:
            for group in match.groups():
                if group:
                    return group
    return ""


def _find_callers(
    repo: Path,
    func_name: str,
    scope_paths: list[str],
    *,
    skip_file: str,
    limit: int,
) -> list[tuple[str, int, str]]:
    if len(func_name) < 2 or func_name in {"main", "init", "run", "get", "set", "new", "New"}:
        return []
    # A bare reference counts too: callbacks and URL tables pass the function itself.
    name = re.escape(func_name)
    pattern = re.compile(rf"\b{name}\s*\(|[(,=\[:]\s*(?:[\w.]+\.)?{name}\s*[,)\]]")
    hits: list[tuple[str, int, str]] = []
    for relative in scope_paths[:400]:
        portable = relative.replace("\\", "/")
        lines = _read_lines(repo, portable)
        if not lines:
            continue
        for num, text in enumerate(lines, start=1):
            if pattern.search(text) and _FUNC_DEF.match(text) is None:
                if portable == skip_file and len(hits) >= limit:
                    break
                hits.append((portable, num, text.strip()))
                if len(hits) >= limit:
                    return hits
    return hits


def _find_symbol_line(lines: list[str], symbol: str) -> int | None:
    pattern = re.compile(rf"\b{re.escape(symbol)}\b")
    for num, text in enumerate(lines, start=1):
        if pattern.search(text):
            return num
    return None


def _parse_json(raw: str) -> dict | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.IGNORECASE | re.DOTALL)
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        parsed = json.loads(cleaned[start : end + 1])
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _clean_role(raw: str) -> Role:
    value = raw.strip().lower()
    return value if value in _VALID_ROLES else ""  # type: ignore[return-value]


def _clean_priority(raw: str) -> VerifyPriority:
    value = raw.strip().upper()
    if value in {"P1", "P2", "P3"}:
        return value  # type: ignore[return-value]
    if raw.strip().lower() == "none":
        return "none"
    return ""


def _band_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"
