"""Command line for Silent Blue."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import typer

from silentblue import __version__
from silentblue.batch import run_batch
from silentblue.checkpoints import prune_runs
from silentblue.deploy import run_deploy
from silentblue.config import load_config
from silentblue.envfile import load_operator_env
from silentblue.errors import SilentBlueError
from silentblue.ingest import run_ingest
from silentblue.layout import command_text
from silentblue.redact import configure_logging, redact
from silentblue.remediate import run_remediate
from silentblue.cost import format_usd
from silentblue.report import parse_formats
from silentblue.model import configured_model, route_status
from silentblue.runner import clean_repo, estimate_repo, resolve_state_dir, run_scan
from silentblue.session import run_session
from silentblue.validate import run_validate
from silentblue.refresh import run_refresh
from silentblue.verify import run_verify

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Silent Blue defensive security harness.",
)


@app.callback()
def _root() -> None:
    """Silent Blue defensive security harness."""


@app.command()
def setup(
    config: Path | None = typer.Option(None, "--config", help="Profile outside the repository."),
    state_dir: Path | None = typer.Option(None, "--state-dir"),
) -> None:
    """Check that the local environment can run a deterministic scan."""

    code, text = _readiness(config, state_dir)
    lines = text.splitlines()
    if code == 0:
        lines.append("Next: python -m silentblue estimate --repo examples/sample")
        lines.append("Then: python -m silentblue scan --repo examples/sample")
        if "assess key: absent" in text:
            lines.append("For assess, copy .env.example to .env and set SILENTBLUE_API_KEY.")
    _emit(lines)
    raise typer.Exit(code=code)


@app.command()
def doctor(
    config: Path | None = typer.Option(None, "--config"),
    state_dir: Path | None = typer.Option(None, "--state-dir"),
) -> None:
    """Check config and the state directory. This command makes no network calls."""

    code, text = _readiness(config, state_dir)
    _emit(text.splitlines())
    raise typer.Exit(code=code)


@app.command()
def estimate(
    repo: Path = typer.Option(..., "--repo", exists=True, file_okay=False),
    config: Path | None = typer.Option(None, "--config"),
    profile: str | None = typer.Option(None, "--profile"),
    verify: bool | None = typer.Option(
        None, "--verify/--no-verify", help="Include or exclude second-layer verification calls."
    ),
) -> None:
    """Preview scope. Estimation makes no model calls."""

    try:
        code, text = estimate_repo(
            repo=repo,
            config_path=config,
            cwd=Path.cwd(),
            profile=profile,
            verify=verify,
        )
    except SilentBlueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc
    _emit(text.splitlines())
    raise typer.Exit(code=code)


@app.command()
def run(
    repo: Path = typer.Option(..., "--repo", exists=True, file_okay=False),
    state_dir: Path | None = typer.Option(None, "--state-dir"),
    output_dir: Path | None = typer.Option(
        None, "--output-dir", help="External root for per-repo scan outputs (default: ./scans)."
    ),
    manifest_dir: Path | None = typer.Option(None, "--manifest-dir"),
    fresh: bool = typer.Option(
        False,
        "--fresh",
        help="Force an opening detect scan even when findings.json already exists.",
    ),
) -> None:
    """Open a session. Type /help at the prompt."""

    code = run_session(
        repo,
        state_dir=state_dir,
        output_dir=output_dir,
        manifest_dir=manifest_dir,
        router=True,
        fresh_open=fresh,
    )
    raise typer.Exit(code=code)


@app.command()
def scan(
    repo: Path = typer.Option(..., "--repo", exists=True, file_okay=False),
    stop_after: str = typer.Option("d9", "--stop-after"),
    config: Path | None = typer.Option(None, "--config"),
    state_dir: Path | None = typer.Option(None, "--state-dir"),
    output_dir: Path | None = typer.Option(
        None, "--output-dir", help="External root for per-repo scan outputs (default: ./scans)."
    ),
    manifest_dir: Path | None = typer.Option(None, "--manifest-dir"),
    profile: str | None = typer.Option(None, "--profile", help="detect or assess."),
    report_format: str = typer.Option(
        "json,md,sarif,html,pdf",
        "--format",
        help="Comma-separated list: json, md, sarif, html, pdf, yaml.",
    ),
    resume: bool = typer.Option(False, "--resume"),
    fresh: bool = typer.Option(False, "--fresh", help="Ignore previous findings and checkpoints."),
    osv: bool = typer.Option(False, "--osv", help="Query OSV for pinned PyPI and npm packages."),
    verify: bool | None = typer.Option(
        None,
        "--verify/--no-verify",
        help="Enable or disable the second-layer verification agent for this scan.",
    ),
    max_calls: int | None = typer.Option(
        None, "--max-calls", min=1, help="Model calls allowed for this invocation, including a resume."
    ),
) -> None:
    """Scan a repository and write the selected report formats."""

    try:
        selected = parse_formats(report_format)
    except SilentBlueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc
    result = run_scan(
        repo=repo,
        stop_after=stop_after,
        config_path=config,
        state_dir=state_dir,
        output_dir=output_dir,
        manifest_dir=manifest_dir,
        resume=resume,
        fresh=fresh,
        cwd=Path.cwd(),
        argv=[redact(item) for item in sys.argv],
        profile=profile,
        formats=selected,
        osv=True if osv else None,
        verify=verify,
        max_calls=max_calls,
    )
    stream = sys.stderr if result.exit_code else sys.stdout
    lines = [
        f"silentblue {__version__}",
        result.message,
        f"findings: {result.finding_count}",
    ]
    if result.findings_path:
        lines.append(f"report: {result.findings_path}")
    if result.exit_code == 0:
        lines.append(f"estimated_cost_usd: {format_usd(result.estimated_cost_usd, result.rate_known)}")
        lines.append(
            f"actual_cost_usd: {format_usd(result.actual_cost_usd, result.usage_known and result.rate_known)}"
        )
    if result.outcome_cli:
        lines.extend(["", *result.outcome_cli])
    _emit(lines, stream=stream)
    raise typer.Exit(code=result.exit_code)


@app.command()
def verify(
    repo: Path = typer.Option(..., "--repo", exists=True, file_okay=False),
    findings: Path | None = typer.Option(None, "--findings"),
    config: Path | None = typer.Option(None, "--config"),
    state_dir: Path | None = typer.Option(None, "--state-dir"),
    output_dir: Path | None = typer.Option(None, "--output-dir"),
    report_format: str = typer.Option(
        "json,md,sarif,html,pdf",
        "--format",
        help="Comma-separated list: json, md, sarif, html, pdf, yaml.",
    ),
    max_calls: int | None = typer.Option(None, "--max-calls", min=1, help="Model calls allowed for this invocation."),
) -> None:
    """Run the second-layer verification agent on an existing report."""

    try:
        selected = parse_formats(report_format)
    except SilentBlueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc
    result = run_verify(
        repo=repo,
        findings=findings,
        config_path=config,
        state_dir=state_dir,
        output_dir=output_dir,
        cwd=Path.cwd(),
        formats=selected,
        max_calls=max_calls,
    )
    stream = sys.stderr if result.exit_code else sys.stdout
    lines = [
        f"silentblue {__version__}",
        result.message,
        f"findings: {result.finding_count}",
        f"model_calls: {result.model_calls}",
    ]
    if result.findings_path:
        lines.append(f"report: {result.findings_path}")
    lines.append(
        f"actual_cost_usd: {format_usd(result.actual_cost_usd, result.usage_known and result.rate_known)}"
    )
    if result.outcome_cli:
        lines.extend(["", *result.outcome_cli])
    _emit(lines, stream=stream)
    raise typer.Exit(code=result.exit_code)


@app.command()
def refresh(
    repo: Path = typer.Option(..., "--repo", exists=True, file_okay=False),
    findings: Path | None = typer.Option(None, "--findings"),
    config: Path | None = typer.Option(None, "--config"),
    state_dir: Path | None = typer.Option(None, "--state-dir"),
    output_dir: Path | None = typer.Option(None, "--output-dir"),
    report_format: str = typer.Option(
        "json,md,sarif,html,pdf",
        "--format",
        help="Comma-separated list: json, md, sarif, html, pdf, yaml.",
    ),
) -> None:
    """Rewrite an existing report with the current checks. No model calls."""

    try:
        selected = parse_formats(report_format)
    except SilentBlueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc
    result = run_refresh(
        repo=repo,
        findings=findings,
        config_path=config,
        state_dir=state_dir,
        output_dir=output_dir,
        cwd=Path.cwd(),
        formats=selected,
    )
    stream = sys.stderr if result.exit_code and result.findings_path is None else sys.stdout
    lines = [
        f"silentblue {__version__}",
        result.message,
        f"findings: {result.finding_count}",
        "model_calls: 0",
        "actual_cost_usd: 0.0000",
    ]
    if result.findings_path:
        lines.append(f"report: {result.findings_path}")
    _emit(lines, stream=stream)
    raise typer.Exit(code=result.exit_code)


@app.command()
def prompts(
    action: str = typer.Argument("list", help="list or show."),
    name: str | None = typer.Argument(None, help="Prompt id when action is show."),
    repo: Path | None = typer.Option(None, "--repo"),
) -> None:
    """Inspect versioned prompt templates (including SILENTBLUE_PROMPTS_DIR overrides)."""

    from silentblue.prompts import get_prompt, list_prompts

    try:
        if action == "list":
            items = list_prompts(repo=repo)
            lines = [f"{item.prompt_id} ({item.stage} v{item.version})  {item.description}" for item in items]
            _emit(lines or ["No prompts found."])
            raise typer.Exit(code=0)
        if action == "show" and name:
            tpl = get_prompt(name, repo=repo)
            if tpl is None:
                typer.echo(f"error: unknown prompt {name}", err=True)
                raise typer.Exit(code=2)
            typer.echo(tpl.source.read_text(encoding="utf-8"))
            raise typer.Exit(code=0)
    except SilentBlueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc
    typer.echo("error: use 'prompts list' or 'prompts show <name>'", err=True)
    raise typer.Exit(code=2)


@app.command()
def models(
    action: str = typer.Argument("list", help="list or show."),
    name: str | None = typer.Argument(None, help="Model id when action is show."),
) -> None:
    """List catalog models with tier and list price, or show one model in full."""

    from silentblue.model_catalog import load_catalog, override_path
    from silentblue.model import PROVIDERS, price_lines

    try:
        catalog = load_catalog()
        if action == "list":
            defaults = {spec.default_model for spec in PROVIDERS.values()}
            lines = []
            for entry in sorted(catalog.values(), key=lambda item: (item.provider, item.model_id)):
                tier = "default" if entry.model_id in defaults else "opt-in"
                daybreak = "  daybreak-blue" if entry.daybreak == "blue" else ""
                lines.append(
                    f"{entry.provider:<9} {entry.model_id:<20} {tier:<7} "
                    f"{entry.input:g} in / {entry.output:g} out USD per 1M{daybreak}"
                )
            lines.append("")
            lines.append("Opt-in models run only when SILENTBLUE_MODEL names them.")
            lines.append(f"Add or change models in {override_path()}.")
            _emit(lines)
            raise typer.Exit(code=0)
        if action == "show" and name:
            entry = catalog.get(name)
            if entry is None:
                typer.echo(f"error: unknown model {name}. Run 'silentblue models list'.", err=True)
                raise typer.Exit(code=2)
            lines = [f"Model: {entry.model_id}", f"Provider: {entry.provider}"]
            lines.extend(price_lines(entry.provider, entry.model_id))
            if entry.context:
                lines.append(f"Context window: {entry.context:,} tokens")
            if entry.max_output:
                lines.append(f"Max output: {entry.max_output:,} tokens, thinking included")
            if entry.efforts:
                default = f" (default {entry.default_effort})" if entry.default_effort else ""
                lines.append(f"Effort levels: {', '.join(entry.efforts)}{default}")
            lines.append(f"Estimate assumes: {entry.typical_output:,} output tokens per call")
            lines.append(f"Daybreak Blue: {'yes' if entry.daybreak == 'blue' else 'no'}")
            if entry.source:
                lines.append(f"Source: {entry.source}")
            lines.append(f"Catalog: {entry.origin}")
            _emit(lines)
            raise typer.Exit(code=0)
    except SilentBlueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc
    typer.echo("error: use 'models list' or 'models show <id>'", err=True)
    raise typer.Exit(code=2)


@app.command()
def remediate(
    repo: Path = typer.Option(..., "--repo", exists=True, file_okay=False),
    mode: str = typer.Option("report-only", "--mode", help="report-only or fix."),
    fix: bool = typer.Option(False, "--fix", help="Apply patches the policy gate accepted."),
    findings: Path | None = typer.Option(None, "--findings"),
    config: Path | None = typer.Option(None, "--config"),
    output_dir: Path | None = typer.Option(None, "--output-dir"),
    manifest_dir: Path | None = typer.Option(None, "--manifest-dir"),
) -> None:
    """Write one remediation case per confirmed gap."""

    result = run_remediate(
        repo=repo,
        mode=mode,
        fix=fix,
        findings=findings,
        config_path=config,
        output_dir=output_dir,
        manifest_dir=manifest_dir,
        cwd=Path.cwd(),
        argv=[redact(item) for item in sys.argv],
    )
    stream = sys.stderr if result.exit_code else sys.stdout
    lines = [f"silentblue {__version__}", result.message, f"cases: {result.case_count}"]
    if result.case_dir:
        lines.append(f"cases directory: {result.case_dir}")
    _emit(lines, stream=stream)
    raise typer.Exit(code=result.exit_code)


@app.command()
def validate(
    repo: Path = typer.Option(..., "--repo", exists=True, file_okay=False),
    case: str | None = typer.Option(None, "--case", help="One sb1_ case id."),
    config: Path | None = typer.Option(None, "--config"),
    output_dir: Path | None = typer.Option(None, "--output-dir"),
    manifest_dir: Path | None = typer.Option(None, "--manifest-dir"),
) -> None:
    """Record a host verdict for each remediation case."""

    result = run_validate(
        repo=repo,
        case_id=case,
        config_path=config,
        output_dir=output_dir,
        manifest_dir=manifest_dir,
        cwd=Path.cwd(),
        argv=[redact(item) for item in sys.argv],
    )
    stream = sys.stderr if result.exit_code else sys.stdout
    lines = [f"silentblue {__version__}", result.message, f"cases: {result.case_count}"]
    lines.extend(f"{case_id}: {verdict}" for case_id, verdict in result.verdicts.items())
    _emit(lines, stream=stream)
    raise typer.Exit(code=result.exit_code)


@app.command()
def deploy(
    repo: Path = typer.Option(..., "--repo", exists=True, file_okay=False),
    url: str = typer.Option("", "--url", help="One http or https URL. Requested once."),
    snapshot: Path | None = typer.Option(None, "--snapshot", help="Account file outside the repository."),
    deploy_dir: Path | None = typer.Option(None, "--deploy-dir", help="Extra directory of deployment files."),
    findings: Path | None = typer.Option(None, "--findings"),
    output_dir: Path | None = typer.Option(None, "--output-dir"),
    manifest_dir: Path | None = typer.Option(None, "--manifest-dir"),
) -> None:
    """Review the declared deployment and one named URL."""

    result = run_deploy(
        repo=repo,
        url=url or None,
        snapshot=snapshot,
        deploy_dir=deploy_dir,
        findings=findings,
        output_dir=output_dir,
        manifest_dir=manifest_dir,
        cwd=Path.cwd(),
        argv=[redact(item) for item in sys.argv],
    )
    stream = sys.stderr if result.exit_code else sys.stdout
    lines = [
        f"silentblue {__version__}",
        result.message,
        f"declared: {result.declared_count}",
        f"observed: {result.observed_count}",
    ]
    if result.findings_path:
        lines.append(f"report: {result.findings_path}")
    _emit(lines, stream=stream)
    raise typer.Exit(code=result.exit_code)


@app.command()
def ingest(
    repo: Path = typer.Option(..., "--repo", exists=True, file_okay=False),
    sarif: Path = typer.Option(..., "--sarif", exists=True, dir_okay=False),
    output_dir: Path | None = typer.Option(None, "--output-dir"),
    manifest_dir: Path | None = typer.Option(None, "--manifest-dir"),
) -> None:
    """Import SARIF 2.1.0 results into a Silent Blue report."""

    result = run_ingest(
        repo=repo,
        sarif=sarif,
        output_dir=output_dir,
        manifest_dir=manifest_dir,
        cwd=Path.cwd(),
        argv=[redact(item) for item in sys.argv],
    )
    stream = sys.stderr if result.exit_code else sys.stdout
    lines = [f"silentblue {__version__}", result.message, f"findings: {result.finding_count}"]
    if result.findings_path:
        lines.append(f"report: {result.findings_path}")
    _emit(lines, stream=stream)
    raise typer.Exit(code=result.exit_code)


@app.command("batch")
def batch_scan(
    repo_list: Path = typer.Option(..., "--list", exists=True, dir_okay=False),
    state_dir: Path | None = typer.Option(None, "--state-dir"),
    output_dir: Path | None = typer.Option(None, "--output-dir"),
    manifest_dir: Path | None = typer.Option(None, "--manifest-dir"),
) -> None:
    """Scan each repository in a list. The detect profile makes no model calls."""

    result = run_batch(
        repo_list=repo_list,
        state_dir=state_dir,
        output_dir=output_dir,
        manifest_dir=manifest_dir,
        cwd=Path.cwd(),
        argv=[redact(item) for item in sys.argv],
    )
    stream = sys.stderr if result.exit_code else sys.stdout
    lines = [
        f"silentblue {__version__}",
        result.message,
        f"repos: {len(result.repos)}",
        f"model_calls: {result.model_calls}",
    ]
    _emit(lines, stream=stream)
    raise typer.Exit(code=result.exit_code)


@app.command()
def gc(
    state_dir: Path | None = typer.Option(None, "--state-dir"),
    keep_runs: int = typer.Option(100, "--keep-runs", min=0),
    max_age_days: int = typer.Option(5, "--max-age-days", min=0),
    dry_run: bool = typer.Option(False, "--dry-run"),
) -> None:
    """Prune old run checkpoints. Reports on disk are left in place."""

    configure_logging()
    directory = _gc_state_dir(state_dir)
    removed = prune_runs(
        directory,
        keep_runs=keep_runs,
        max_age_days=max_age_days,
        dry_run=dry_run,
    )
    action = "would remove" if dry_run else "removed"
    typer.echo(f"{action}: {len(removed)}")
    for path in removed:
        typer.echo(path.name)


@app.command()
def clean(
    repo: Path = typer.Option(..., "--repo", exists=True, file_okay=False),
    state_dir: Path | None = typer.Option(None, "--state-dir"),
    output_dir: Path | None = typer.Option(None, "--output-dir"),
    config: Path | None = typer.Option(None, "--config"),
    include_all: bool = typer.Option(False, "--all", help="Remove accepted threat model files too."),
) -> None:
    """Clear generated scan reports, remediation cases, and cached checkpoints for a repository."""

    try:
        code, message = clean_repo(
            repo=repo,
            state_dir=state_dir,
            output_dir=output_dir,
            cwd=Path.cwd(),
            config_path=config,
            include_all=include_all,
        )
    except SilentBlueError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc
    _emit(message.splitlines(), stream=sys.stderr if code else sys.stdout)
    raise typer.Exit(code=code)


def main() -> None:
    """Console-script entry point."""

    configure_logging()
    app()


def _emit(lines: list[str], stream=None) -> None:
    if stream not in (None, sys.stdout):
        for line in lines:
            typer.echo(line, file=stream)
        return
    typer.echo(command_text(lines))


def _readiness(
    config: Path | None,
    state_dir: Path | None = None,
) -> tuple[int, str]:
    configure_logging()
    version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    lines = [f"silentblue {__version__}", f"python: {version}"]
    if sys.version_info < (3, 11):
        lines.append("config: skipped")
        lines.append("state: skipped")
        return 1, "\n".join(lines)
    imaginary = Path.cwd() / "__silentblue_readiness_target__"
    loaded_files = load_operator_env(imaginary, Path.cwd())
    if loaded_files:
        lines.append("env file: " + ", ".join(str(path) for path in loaded_files))
    else:
        lines.append("env file: absent")
    try:
        loaded = load_config(config, Path.cwd(), imaginary)
        lines.append(f"config: ok ({loaded.profile})")
    except SilentBlueError as exc:
        lines.append(f"config: {exc}")
        lines.append("state: skipped")
        return exc.exit_code, "\n".join(lines)
    try:
        resolved = resolve_state_dir(state_dir, imaginary)
        lines.append(f"state: ok ({resolved})")
    except SilentBlueError as exc:
        lines.append(f"state: {exc}")
        return 1, "\n".join(lines)
    lines.append("model_calls: 0")
    key_state = "present" if os.environ.get("SILENTBLUE_API_KEY", "").strip() else "absent"
    lines.append(f"assess key: {key_state}")
    try:
        lines.extend(route_status(configured_model(loaded.model)))
    except SilentBlueError as exc:
        lines.append(f"model: {exc}")
    lines.append("This check does not call the model.")
    from silentblue.supply import ca_bundle_label, load_ca, osv_endpoint

    lines.append(f"ca bundle: {ca_bundle_label(None)}")
    ready, note = load_ca(None)
    if not ready:
        lines.append(note)
    url, _host, source, url_note = osv_endpoint()
    if url:
        lines.append(f"osv url: {url} ({source})")
    else:
        lines.append(f"osv url: missing. {url_note}")
    return 0, "\n".join(lines)


def _gc_state_dir(flag: Path | None) -> Path:
    if flag is not None:
        return flag.expanduser().resolve()
    env = os.environ.get("SILENTBLUE_STATE_DIR")
    if env:
        return Path(env).expanduser().resolve()
    return Path.home() / ".silentblue" / "state"
