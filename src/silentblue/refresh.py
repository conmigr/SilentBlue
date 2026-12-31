"""Rewrite an existing report with the current gates. No model calls."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from silentblue import __version__
from silentblue.config import load_config
from silentblue.detectors import detect
from silentblue.envfile import load_operator_env
from silentblue.errors import SilentBlueError, UsageError
from silentblue.evidence import placeholder_credential
from silentblue.manifests import ruleset_digest
from silentblue.models import DroppedFinding, FinalReport, Finding, RunState, ScanResult
from silentblue.paths import is_reparse_point, is_within
from silentblue.rank import distinct_case_ids
from silentblue.reach import apply_reach, product_gap
from silentblue.redact import configure_logging, redact
from silentblue.report import build_report, parse_formats, write_report
from silentblue.runner import _require_repo, resolve_state_dir
from silentblue.scope import collect_scope
from silentblue.workspace import report_dir_for

_SECRET_WORDS = (
    "secret",
    "api key",
    "api_key",
    "apikey",
    "credential",
    "password",
    "token",
    "hardcoded",
    "webhook",
    "url",
    "endpoint",
)


def run_refresh(
    *,
    repo: Path,
    findings: Path | None = None,
    config_path: Path | None = None,
    state_dir: Path | None = None,
    output_dir: Path | None = None,
    cwd: Path | None = None,
    formats: set[str] | list[str] | None = None,
) -> ScanResult:
    """Reapply the current detectors and report layout to an existing findings.json."""

    configure_logging()
    work = cwd or Path.cwd()
    try:
        root = _require_repo(repo)
        load_operator_env(root, work)
        config = load_config(config_path, work, root, "detect")
        state_root = resolve_state_dir(state_dir, root)
        findings_path = _findings_path(root, findings, config.output.dirname, output_dir, work)
        report = FinalReport.model_validate_json(findings_path.read_text(encoding="utf-8"))
        scope = collect_scope(root, config.scope, extra_exclude_dirs={config.output.dirname})
        detected, detect_dropped = detect(root, scope)
        kept, closed = _keep_prior(root, report.findings)
        kept, covered = _drop_covered_execution(kept, detected)
        closed.extend(covered)
        merged = distinct_case_ids([*detected, *kept])
        merged = _carry_verification(merged, report.findings)
        reached, reach_dropped = apply_reach(
            root, merged, [item.path for item in scope.files], scope=scope
        )
        dropped = [*detect_dropped, *closed, *reach_dropped]
        now = datetime.now(timezone.utc)
        state = RunState(
            tool_version=__version__,
            ruleset_digest=ruleset_digest(),
            run_id="refresh",
            repo=str(root),
            repo_name=root.name,
            started_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            stop_after="d9",
            scope=scope,
            findings=reached,
            dropped=dropped,
            reach_applied=True,
            advisories=report.advisories,
            advisory_note=report.advisory_note,
            advisory_fingerprint=report.advisory_fingerprint,
            verification_summary=report.verification_summary,
            model_calls=report.metrics.model_calls,
            input_tokens=report.metrics.input_tokens,
            output_tokens=report.metrics.output_tokens,
            usage_known=report.metrics.usage_known,
            estimated_cost_usd=report.metrics.estimated_cost_usd,
            rate_known=report.metrics.rate_known,
            model_provider=report.metrics.model_provider,
            model_name=report.metrics.model_name,
        )
        stages = dict(report.stages)
        stages["d9"] = "completed"
        rebuilt = build_report(
            state,
            stages,
            generated_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            profile=report.profile,
            state_dir=state_root,
            output_dir=output_dir,
            cwd=work,
        )
        metrics = report.metrics.model_copy(
            update={
                "files": rebuilt.metrics.files,
                "bytes": rebuilt.metrics.bytes,
                "findings": len(rebuilt.findings),
                "dropped": len(rebuilt.dropped),
            }
        )
        summary = redact(
            rebuilt.summary
            + " Report refreshed with the current checks. This refresh made no model calls."
        )
        updated = rebuilt.model_copy(
            update={
                "metrics": metrics,
                "summary": summary,
                "coverage": report.coverage if report.coverage is not None else rebuilt.coverage,
                "access": report.access if report.access is not None else rebuilt.access,
                "verification_summary": report.verification_summary,
                "hollow": report.hollow,
            }
        )
        selected = set(formats) if formats is not None else parse_formats("json,md,sarif,html,pdf")
        out_path = write_report(
            updated,
            root,
            config.output.dirname,
            now,
            formats=selected,
            output_dir=output_dir,
            cwd=work,
        )
        open_gaps = sum(1 for finding in updated.findings if product_gap(finding))
        return ScanResult(
            exit_code=1 if open_gaps else 0,
            message=(
                f"refreshed {len(updated.findings)} findings with no model calls; "
                f"release gate: {open_gaps} product {'gap' if open_gaps == 1 else 'gaps'}"
            ),
            finding_count=len(updated.findings),
            report_dir=str(out_path.parent),
            findings_path=str(out_path if out_path.name == "findings.json" else findings_path),
            estimated_cost_usd=0.0,
            actual_cost_usd=0.0,
        )
    except SilentBlueError as exc:
        return ScanResult(exit_code=exc.exit_code, message=str(exc))


def _findings_path(
    root: Path,
    findings: Path | None,
    dirname: str,
    output_dir: Path | None,
    work: Path,
) -> Path:
    if findings is not None:
        src = findings.expanduser()
        if is_reparse_point(src):
            raise UsageError("findings path must not be a symlink or junction")
        resolved = src.resolve()
        if is_within(root, resolved):
            raise UsageError("findings path must be outside the repository")
        path = resolved
    else:
        path = report_dir_for(root, dirname, output_dir=output_dir, cwd=work) / "findings.json"
    if not path.is_file():
        raise UsageError(f"findings report not found: {path}")
    return path


def _keep_prior(repo: Path, findings: list[Finding]) -> tuple[list[Finding], list[DroppedFinding]]:
    kept: list[Finding] = []
    closed: list[DroppedFinding] = []
    for finding in findings:
        if finding.origin == "detector" and finding.rule_id != "dependency-vulnerable":
            continue
        line = _current_line(repo, finding.file, finding.line)
        if line is None:
            closed.append(
                DroppedFinding(
                    rule_id=finding.rule_id,
                    file=finding.file,
                    line=finding.line,
                    reason="stale",
                )
            )
            continue
        if _secretish(finding) and placeholder_credential(line):
            closed.append(
                DroppedFinding(
                    rule_id=finding.rule_id,
                    file=finding.file,
                    line=finding.line,
                    reason="fixture",
                )
            )
            continue
        kept.append(finding.model_copy(update={"snippet": redact(line)[:240], "number": 0}))
    return kept, closed


def _carry_verification(findings: list[Finding], prior: list[Finding]) -> list[Finding]:
    by_key = {
        (item.file, item.line, item.rule_id, item.advisory_id): item
        for item in prior
        if item.verification is not None
    }
    carried: list[Finding] = []
    for finding in findings:
        if finding.verification is not None:
            carried.append(finding)
            continue
        old = by_key.get((finding.file, finding.line, finding.rule_id, finding.advisory_id))
        if old is None:
            carried.append(finding)
            continue
        carried.append(finding.model_copy(update={"verification": old.verification}))
    return carried


_EXECUTION_COVER = frozenset(
    {
        "assessment-injection",
        "assessment-deserialization",
        "dynamic-eval",
        "shell-command",
        "shell-enabled",
        "unsafe-deserialization",
        "template-from-string",
    }
)


def _drop_covered_execution(
    kept: list[Finding], detected: list[Finding]
) -> tuple[list[Finding], list[DroppedFinding]]:
    covered = {
        (item.file, item.line)
        for item in detected
        if item.rule_id == "request-reaches-code-execution"
    }
    if not covered:
        return kept, []
    kept_rows: list[Finding] = []
    closed: list[DroppedFinding] = []
    for finding in kept:
        if finding.rule_id in _EXECUTION_COVER and (finding.file, finding.line) in covered:
            closed.append(
                DroppedFinding(
                    rule_id=finding.rule_id,
                    file=finding.file,
                    line=finding.line,
                    reason="duplicate",
                )
            )
            continue
        kept_rows.append(finding)
    return kept_rows, closed


def _secretish(finding: Finding) -> bool:
    text = f"{finding.rule_id} {finding.control_family} {finding.category} {finding.title}".lower()
    return any(word in text for word in _SECRET_WORDS)


def _current_line(repo: Path, relative: str, line: int) -> str | None:
    target = repo / relative
    if not is_within(repo, target) or is_reparse_point(target) or not target.is_file():
        return None
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    if line < 1 or line > len(lines):
        return None
    return lines[line - 1]
