"""Validation suite for follow-up scan eviction, active manifests, reachability, CVSS coherence, and report accuracy."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from typer.testing import CliRunner

from silentblue import __version__
from silentblue.assess import _carried_findings
from silentblue.checkpoints import CheckpointStore
from silentblue.cli import app
from silentblue.dialogue import interpret
from silentblue.manifests import active_requirement_files, import_roots_for, is_inactive_manifest, ruleset_digest
from silentblue.models import (
    ComponentDetail as Component,
    FinalReport,
    Finding,
    Metrics,
    RunState,
    ScopeConfig,
    ScopeResult,
)
from silentblue.reach import HYGIENE_SENTENCE, LATENT_SENTENCE, apply_reach
from silentblue.reading import _cvss_body, _repair_parts, matter, render_html, render_markdown
from silentblue.repair import upgrade_remediation
from silentblue.report import build_report, write_report
from silentblue.runner import clean_repo, run_scan
from silentblue.scope import collect_scope
from silentblue.supply import _BY_RULE, cvss_v3_score
from silentblue.titles import specific_title


def _scope(repo: Path) -> ScopeResult:
    return collect_scope(repo, ScopeConfig())


def _metrics(findings: int = 0, dropped: int = 0) -> Metrics:
    return Metrics(
        files=1,
        bytes=100,
        languages={"python": 1},
        primary_language="python",
        manifests=[],
        control_hints=[],
        findings=findings,
        dropped=dropped,
    )


def _state(repo: Path, scope: ScopeResult | None = None, **extra) -> RunState:
    base = {
        "run_id": "r_test",
        "repo": str(repo),
        "repo_name": repo.name,
        "started_at": "2026-12-05T00:00:00Z",
        "stop_after": "d9",
        "tool_version": __version__,
        "ruleset_digest": ruleset_digest(),
        "scope": scope if scope is not None else ScopeResult(files=[]),
    }
    base.update(extra)
    return RunState(**base)


def _load_report(workspace: dict[str, Path]) -> FinalReport:
    payload = (workspace["out"] / "security-scan" / "findings.json").read_text(encoding="utf-8")
    return FinalReport.model_validate_json(payload)


def _band_for_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


# ---------------------------------------------------------------------------
# Phase 0: Follow-up scan auto-eviction, --fresh, clean, and latest/history
# ---------------------------------------------------------------------------


def test_carried_findings_evict_when_line_changes_or_file_is_deleted(workspace):
    repo = workspace["repo"]
    (repo / "app.py").write_text('def run(cmd):\n    os.system("sh -c " + cmd)\n', encoding="utf-8")
    scope = _scope(repo)
    digest = ruleset_digest()

    carried_row = Finding(
        case_id="sb1_" + "11" * 16,
        rule_id="assessment-injection",
        control_family="injection",
        severity="high",
        title="Shell command in app.py",
        file="app.py",
        line=2,
        snippet='os.system("sh -c " + cmd)',
        description="Command built from input.",
        remediation="Pass an argument list.",
        confidence=0.85,
        verdict="confirmed",
        origin="assessment",
    )
    deleted_row = Finding(
        case_id="sb1_" + "22" * 16,
        rule_id="assessment-injection",
        control_family="injection",
        severity="high",
        title="Old file",
        file="removed.py",
        line=1,
        snippet="eval(x)",
        description="Old code.",
        remediation="Remove eval.",
        confidence=0.85,
        verdict="confirmed",
        origin="assessment",
    )
    scan_dir = workspace["out"] / "security-scan"
    scan_dir.mkdir(parents=True, exist_ok=True)
    prior = FinalReport(
        version=__version__,
        ruleset_digest=digest,
        generated_at="2026-12-05T00:00:00Z",
        repo_name=repo.name,
        stop_after="d9",
        stages={},
        summary="Prior run.",
        metrics=_metrics(findings=2),
        findings=[carried_row, deleted_row],
        dropped=[],
    )
    (scan_dir / "findings.json").write_text(
        json.dumps(prior.model_dump(mode="json")),
        encoding="utf-8",
    )

    state = _state(repo, scope, ruleset_digest=digest)
    kept = _carried_findings(repo, "security-scan", state)
    assert [row.case_id for row in kept] == [carried_row.case_id]

    # Fix line 2 in app.py on disk -> carried finding automatically evicts
    (repo / "app.py").write_text('def run(cmd):\n    subprocess.run(["echo", cmd], check=True)\n', encoding="utf-8")
    state_after_fix = state.model_copy(update={"scope": _scope(repo)})
    assert _carried_findings(repo, "security-scan", state_after_fix) == []

    # Fresh mode ignores carried findings even when line still matches
    (repo / "app.py").write_text('def run(cmd):\n    os.system("sh -c " + cmd)\n', encoding="utf-8")
    state_fresh = state.model_copy(update={"fresh": True})
    assert _carried_findings(repo, "security-scan", state_fresh) == []

    # Ruleset digest change evicts stale carried findings
    state_new_rules = state.model_copy(update={"ruleset_digest": "000000000000"})
    assert _carried_findings(repo, "security-scan", state_new_rules) == []


def test_checkpoint_evicts_on_ruleset_digest_mismatch(workspace):
    store = CheckpointStore(workspace["state"])
    repo = workspace["repo"]
    state = _state(repo, ruleset_digest="aaaa1111bbbb")
    store.save("d5", state)
    assert store.load("d5", repo=str(repo), tool_version=__version__, ruleset_digest="aaaa1111bbbb") is not None
    assert store.load("d5", repo=str(repo), tool_version=__version__, ruleset_digest="cccc2222dddd") is None


def test_write_report_maintains_latest_and_history_and_clean_resets(workspace):
    repo = workspace["repo"]
    (repo / "app.py").write_text(
        'def view(request, conn):\n    conn.execute("SELECT * FROM users WHERE name = " + request.args.get("n"))\n',
        encoding="utf-8",
    )
    first = run_scan(repo=repo, state_dir=workspace["state"], manifest_dir=workspace["manifests"])
    assert first.finding_count >= 1
    assert not (repo / "security-scan").exists()
    report = _load_report(workspace)
    scan_dir = workspace["out"] / "security-scan"
    assert (scan_dir / "latest.html").exists()
    assert (scan_dir / "latest.md").exists()
    assert (scan_dir / "findings.json").exists()

    # Write a second report with a distinct timestamp -> first timestamped report moves to history/
    later = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    write_report(report, repo, "security-scan", later)
    history_dir = scan_dir / "history"
    assert history_dir.is_dir()
    assert list(history_dir.glob("*_report.html"))
    assert len(list(scan_dir.glob("*_report.html"))) == 1

    # Add a threat-model artifact and run clean_repo(include_all=False)
    (scan_dir / "threat-model.json").write_text("{}", encoding="utf-8")
    remed_dir = workspace["out"] / "security-remediation"
    remed_dir.mkdir(parents=True, exist_ok=True)
    (remed_dir / "sb1_case.json").write_text("{}", encoding="utf-8")

    exit_code, msg = clean_repo(repo=repo, state_dir=workspace["state"], include_all=False)
    assert exit_code == 0
    assert "removed" in msg.lower() or "cleared" in msg.lower() or "cleaned" in msg.lower()
    assert not (scan_dir / "findings.json").exists()
    assert not (scan_dir / "latest.html").exists()
    assert not (remed_dir / "sb1_case.json").exists()
    assert (scan_dir / "threat-model.json").exists()

    # Now clean --all via CLI removes threat-model.json as well
    cli_runner = CliRunner()
    res = cli_runner.invoke(
        app,
        ["clean", "--repo", str(repo), "--state-dir", str(workspace["state"]), "--all"],
    )
    assert res.exit_code == 0
    assert not (scan_dir / "threat-model.json").exists()


def test_cli_fresh_and_resume_conflict_and_dialogue_routes_clean_and_fresh(workspace):
    cli_runner = CliRunner()
    res = cli_runner.invoke(
        app,
        ["scan", "--repo", str(workspace["repo"]), "--fresh", "--resume"],
    )
    assert res.exit_code == 2
    assert "--fresh and --resume" in res.output

    assert interpret("clear old scan results").command == "/clean"
    assert interpret("run a fresh scan").command == "/scan fresh"


def test_followup_scan_drops_fixed_vulnerability(workspace):
    repo = workspace["repo"]
    (repo / "app.py").write_text(
        'def view(request, conn):\n    conn.execute("SELECT * FROM t WHERE id = " + request.args.get("id"))\n',
        encoding="utf-8",
    )
    run_scan(repo=repo, state_dir=workspace["state"], manifest_dir=workspace["manifests"])
    first_report = _load_report(workspace)
    assert any(f.rule_id == "sql-unparameterized" for f in first_report.findings)

    # Fix the code using a bound parameter and rerun
    (repo / "app.py").write_text(
        'def view(request, conn):\n    conn.execute("SELECT * FROM t WHERE id = ?", (request.args.get("id"),))\n',
        encoding="utf-8",
    )
    run_scan(repo=repo, state_dir=workspace["state"], manifest_dir=workspace["manifests"])
    second_report = _load_report(workspace)
    assert [f for f in second_report.findings if f.rule_id == "sql-unparameterized"] == []


# ---------------------------------------------------------------------------
# Phase 1: Active manifest resolution & PyPI import aliases
# ---------------------------------------------------------------------------


def test_backup_and_unreferenced_manifests_are_excluded_while_dockerfile_manifest_is_scanned(workspace):
    repo = workspace["repo"]
    (repo / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
    # Unpinned backup / stale / unreferenced files that must NOT trigger findings:
    (repo / "requirements_backup.txt").write_text("flask\ndjango>=4.0\n", encoding="utf-8")
    (repo / "requirements.old").write_text("urllib3\n", encoding="utf-8")
    (repo / "requirements_2024.txt").write_text("pyyaml\n", encoding="utf-8")
    (repo / "requirements_extra.txt").write_text("boto3\n", encoding="utf-8")
    # Custom manifest explicitly installed by Dockerfile -> MUST be active:
    (repo / "Dockerfile").write_text(
        "FROM python:3.12-slim\nCOPY . /app\nRUN pip install -r requirements_worker.txt\n",
        encoding="utf-8",
    )
    (repo / "requirements_worker.txt").write_text("celery\n", encoding="utf-8")
    (repo / "app.py").write_text("import requests\n", encoding="utf-8")

    scope = _scope(repo)
    active = active_requirement_files(repo, scope)
    assert "requirements.txt" in active
    assert "requirements_worker.txt" in active
    assert "requirements_backup.txt" not in active
    assert "requirements_2024.txt" not in active
    assert "requirements_extra.txt" not in active
    assert is_inactive_manifest("requirements_backup.txt", active)

    run_scan(repo=repo, state_dir=workspace["state"], manifest_dir=workspace["manifests"])
    report = _load_report(workspace)
    cited_files = {f.file for f in report.findings}
    assert "requirements_backup.txt" not in cited_files
    assert "requirements.old" not in cited_files
    assert "requirements_2024.txt" not in cited_files
    assert "requirements_extra.txt" not in cited_files
    assert "requirements_worker.txt" in cited_files
    dropped_reasons = {(d.file, d.reason) for d in report.dropped}
    assert ("requirements_backup.txt", "inactive_manifest") in dropped_reasons


def test_pypi_import_aliases_retain_imported_packages_and_drop_unused(workspace):
    assert "yaml" in import_roots_for("PyYAML")
    assert "PIL" in import_roots_for("Pillow")
    assert "dotenv" in import_roots_for("python-dotenv")
    assert "bs4" in import_roots_for("beautifulsoup4")
    assert "jwt" in import_roots_for("PyJWT")

    repo = workspace["repo"]
    (repo / "requirements.txt").write_text("PyYAML==5.3\nPillow==9.0.0\n", encoding="utf-8")
    (repo / "app.py").write_text("import yaml\n\ndef parse(text):\n    return yaml.safe_load(text)\n", encoding="utf-8")
    scope = _scope(repo)
    scope_files = [item.path for item in scope.files]

    yaml_adv = Finding(
        case_id="sb1_" + "aa" * 16,
        rule_id="dependency-vulnerable",
        control_family="supply_chain",
        severity="high",
        title="PyYAML 5.3 has GHSA-yaml",
        file="requirements.txt",
        line=1,
        description="Advisory on PyYAML.",
        remediation="Pin PyYAML==6.0.1.",
        confidence=0.95,
        origin="imported",
        advisory_id="GHSA-yaml",
        advisory_ids=["GHSA-yaml"],
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        component=Component(
            ecosystem="PyPI",
            name="PyYAML",
            version="5.3",
            fixed_version="6.0.1",
            purl="pkg:pypi/pyyaml@5.3",
        ),
    )
    pillow_adv = yaml_adv.model_copy(
        update={
            "case_id": "sb1_" + "bb" * 16,
            "title": "Pillow 9.0.0 has GHSA-pil",
            "line": 2,
            "advisory_id": "GHSA-pil",
            "advisory_ids": ["GHSA-pil"],
            "component": Component(
                ecosystem="PyPI",
                name="Pillow",
                version="9.0.0",
                fixed_version="10.0.0",
                purl="pkg:pypi/pillow@9.0.0",
            ),
        }
    )
    kept, dropped = apply_reach(repo, [yaml_adv, pillow_adv], scope_files, scope=scope)
    assert [row.advisory_id for row in kept] == ["GHSA-yaml"]
    assert any(d.reason == "already_clear" for d in dropped)


# ---------------------------------------------------------------------------
# Phase 2: Runnable scripts vs hygiene & removal of false "Leave this file"
# ---------------------------------------------------------------------------


def test_scripts_dir_is_runnable_not_hygiene_and_tests_do_not_say_would_break(workspace):
    repo = workspace["repo"]
    (repo / "scripts").mkdir()
    (repo / "scripts" / "deploy.py").write_text(
        "import os, sys\n"
        "def run():\n"
        '    os.system("deploy " + sys.argv[1])\n',
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_deploy.py").write_text(
        'def test_query(conn, x):\n    conn.execute("SELECT " + x)\n',
        encoding="utf-8",
    )
    run_scan(repo=repo, state_dir=workspace["state"], manifest_dir=workspace["manifests"])
    report = _load_report(workspace)
    by_file = {f.file: f for f in report.findings}

    script_row = by_file["scripts/deploy.py"]
    assert script_row.verdict != "hygiene"
    assert script_row.severity in {"critical", "high"}
    assert script_row.cvss_score is not None and script_row.cvss_score >= 7.0
    assert "Leave this file" not in script_row.remediation
    assert "would break" not in script_row.remediation

    test_row = by_file["tests/test_deploy.py"]
    assert test_row.verdict == "hygiene"
    assert test_row.severity == "info"
    assert test_row.cvss_score is None
    assert "Leave this file" not in test_row.remediation
    assert "would break" not in test_row.remediation


def test_route_decorator_marks_uncalled_handler_reachable(workspace):
    repo = workspace["repo"]
    (repo / "routes.py").write_text(
        '@app.get("/users")\n'
        "def list_users(sort_col, conn):\n"
        '    return conn.execute(f"SELECT * FROM users ORDER BY {sort_col}")\n',
        encoding="utf-8",
    )
    scope = _scope(repo)
    scope_files = [item.path for item in scope.files]
    row = Finding(
        case_id="sb1_" + "cc" * 16,
        rule_id="assessment-injection",
        control_family="injection",
        severity="high",
        title="SQL order clause in routes.py",
        file="routes.py",
        line=3,
        snippet='    return conn.execute(f"SELECT * FROM users ORDER BY {sort_col}")',
        description="Dynamic SQL in route.",
        remediation="Allowlist sort columns.",
        confidence=0.9,
        verdict="confirmed",
        origin="assessment",
    )
    kept, _ = apply_reach(repo, [row], scope_files, scope=scope)
    stamped = kept[0]
    assert stamped.verdict == "confirmed"
    assert "The entry point is list_users" in stamped.description


# ---------------------------------------------------------------------------
# Phase 3: Coherent Severity & CVSS alignment across all rules and advisories
# ---------------------------------------------------------------------------


def test_every_rule_vector_matches_score_and_severity_band():
    assert len(_BY_RULE) >= 45
    for rule_id, (score, vector) in _BY_RULE.items():
        computed = cvss_v3_score(vector)
        assert computed is not None, f"{rule_id} has invalid CVSS vector {vector}"
        assert computed == score, f"{rule_id}: declared {score} != computed {computed} for {vector}"
        assert _band_for_score(computed) in {"critical", "high", "medium", "low", "info"}


def test_latent_finding_is_downgraded_to_low_and_no_finding_pairs_medium_with_cvss_none(workspace):
    repo = workspace["repo"]
    fake_stripe_token = "sk_" + "live_" + "9876543210abcdef9876543210"
    (repo / "app.py").write_text(
        "def helper(conn, clause):\n"
        '    conn.execute("SELECT * FROM items WHERE " + clause)\n'
        "def main(conn):\n"
        '    helper(conn, "1=1")\n'
        f'API_SECRET = "{fake_stripe_token}"\n',
        encoding="utf-8",
    )
    run_scan(repo=repo, state_dir=workspace["state"], manifest_dir=workspace["manifests"])
    report = _load_report(workspace)
    for row in report.findings:
        if row.cvss_score is None:
            assert row.severity in {"low", "info"}, (
                f"{row.rule_id} at {row.file}:{row.line} paired {row.severity} with CVSS None"
            )
        if row.verdict == "latent":
            assert row.severity in {"low", "info"}
            assert row.cvss_score is None


def test_numeric_only_and_unrated_osv_scores_preserve_coherence(workspace):
    repo = workspace["repo"]
    (repo / "requirements.txt").write_text("pkg==1.0\npkg2==1.0\n", encoding="utf-8")
    (repo / "app.py").write_text("import pkg\nimport pkg2\n", encoding="utf-8")
    scope = _scope(repo)

    numeric_only = Finding(
        case_id="sb1_" + "dd" * 16,
        rule_id="dependency-vulnerable",
        control_family="supply_chain",
        severity="high",
        title="pkg 1.0 has GHSA-num",
        file="requirements.txt",
        line=1,
        description="Advisory with numeric CVSS only.",
        remediation="Upgrade pkg.",
        confidence=0.95,
        origin="imported",
        advisory_id="GHSA-num",
        cvss_score=7.5,
        cvss_vector="",
        component=Component(ecosystem="PyPI", name="pkg", version="1.0", fixed_version="1.1", purl="pkg:pypi/pkg@1.0"),
    )
    unrated = Finding(
        case_id="sb1_" + "ee" * 16,
        rule_id="dependency-vulnerable",
        control_family="supply_chain",
        severity="low",
        title="pkg2 1.0 has PYSEC-unrated",
        file="requirements.txt",
        line=2,
        description="Advisory without upstream CVSS.",
        remediation="Upgrade pkg2.",
        confidence=0.6,
        origin="imported",
        advisory_id="PYSEC-unrated",
        cvss_score=None,
        cvss_vector="",
        component=Component(ecosystem="PyPI", name="pkg2", version="1.0", fixed_version="1.1", purl="pkg:pypi/pkg2@1.0"),
    )
    state = _state(repo, scope, findings=[numeric_only, unrated])
    report = build_report(state, {})
    by_adv = {f.advisory_id: f for f in report.findings}

    assert by_adv["GHSA-num"].cvss_score == 7.5
    assert by_adv["GHSA-num"].severity == "high"
    assert _cvss_body(by_adv["GHSA-num"]) == "7.5 (CVSS 3.1)"

    assert by_adv["PYSEC-unrated"].cvss_score is None
    assert by_adv["PYSEC-unrated"].severity == "low"
    assert _cvss_body(by_adv["PYSEC-unrated"]) == "unrated by upstream advisory"


# ---------------------------------------------------------------------------
# Phase 4 & 5: Non-contradictory Impact, repair unordered, prose vs code, titles
# ---------------------------------------------------------------------------


def test_matter_never_emits_latent_for_active_non_entry_findings():
    secret = Finding(
        case_id="sb1_" + "f1" * 16,
        rule_id="hardcoded-secret",
        control_family="secrets",
        severity="high",
        title="Secret literal assigned to API_KEY in config.py",
        file="config.py",
        line=4,
        description="A live credential literal is stored in source.",
        remediation="Read the key from os.environ and rotate the exposed credential.",
        confidence=0.9,
        verdict="detector",
    )
    why, impact = matter(secret)
    assert LATENT_SENTENCE not in why
    assert LATENT_SENTENCE not in impact
    assert HYGIENE_SENTENCE not in impact
    assert "credential" in impact.lower()

    dep = Finding(
        case_id="sb1_" + "f2" * 16,
        rule_id="dependency-vulnerable",
        control_family="supply_chain",
        severity="high",
        title="PyPI requests 2.19.0 has GHSA-x",
        file="requirements.txt",
        line=1,
        description="Installed package matches GHSA-x.",
        remediation="Pin requests==2.32.3.",
        confidence=0.95,
        verdict="declared",
        origin="imported",
        component=Component(
            ecosystem="PyPI",
            name="requests",
            version="2.19.0",
            fixed_version="2.32.3",
            purl="pkg:pypi/requests@2.19.0",
        ),
    )
    dep_why, dep_impact = matter(dep)
    assert LATENT_SENTENCE not in dep_why
    assert LATENT_SENTENCE not in dep_impact
    assert "requests" in dep_why


def test_unordered_fixed_version_names_version_with_caution():
    text = upgrade_remediation(
        ecosystem="PyPI",
        name="werkzeug",
        version="0.14.1dev1",
        file="requirements.txt",
        line=1,
        advisory_id="GHSA-werk",
        fixed="0.14.1",
        reason="unordered",
        fixes=["0.14.1"],
        direct=True,
    )
    assert "0.14.1" in text
    assert "does not name a fixed version" not in text
    assert "could not be ordered" in text


def test_repair_parts_keeps_english_sentences_out_of_code_blocks_and_renders_clean_html():
    remediation = (
        "If this token was pushed, revoke it in the provider console first.\n"
        "For local development, load the value from environment variables.\n"
        "With rotation complete, update the call site.\n"
        "Return an error when the variable is unset.\n"
        "api_key = os.environ['SERVICE_API_KEY']\n"
        "conn.execute('SELECT * FROM accounts WHERE id = ?', (account_id,))\n"
    )
    prose, code = _repair_parts(remediation)
    assert "If this token was pushed" in prose
    assert "For local development" in prose
    assert "With rotation complete" in prose
    assert "Return an error" in prose
    assert "api_key = os.environ['SERVICE_API_KEY']" in code
    assert "conn.execute('SELECT * FROM accounts WHERE id = ?', (account_id,))" in code

    report = FinalReport(
        version=__version__,
        generated_at="2026-12-05T00:00:00Z",
        repo_name="cleanrepo",
        stop_after="d9",
        stages={},
        summary="Clean report check.",
        metrics=_metrics(findings=1),
        findings=[
            Finding(
                number=1,
                case_id="sb1_" + "99" * 16,
                rule_id="hardcoded-secret",
                control_family="secrets",
                severity="high",
                title="Secret literal assigned to api_key in settings.py",
                file="settings.py",
                line=10,
                snippet="api_key = '[REDACTED]'",
                description="Hardcoded key in settings.py.",
                remediation=remediation,
                confidence=0.9,
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            )
        ],
        dropped=[],
    )
    html = render_html(report)
    md = render_markdown(report)
    assert "class='label'>Remediation:</span><span class='value'>If this token was pushed" in html
    assert "<pre><code>api_key = os.environ[&#x27;SERVICE_API_KEY&#x27;]" in html
    assert "Latent:" not in html
    assert "| **Finding #** | **Severity** | **CVSS** | **Rule** | **Title** |" in md


def test_specific_title_cleans_generic_and_is_named_by_labels():
    title1 = specific_title(
        "Control gap",
        rule_id="assessment-auth",
        file="src/auth/middleware.py",
        description="",
    )
    assert "assessment-" not in title1.lower()
    assert "middleware.py" in title1

    title2 = specific_title(
        "PyYAML 5.3 is named by GHSA-1234 in requirements.txt",
        rule_id="dependency-vulnerable",
        file="requirements.txt",
        description="PyYAML 5.3 has GHSA-1234 in requirements.txt.",
    )
    assert "is named by" not in title2
    assert "has GHSA-1234" in title2


def test_target_repo_remains_strictly_untouched_and_collision_names_separate(workspace, monkeypatch):
    # Unset SILENTBLUE_OUTPUT_DIR so default ./scans/<repo-name> behavior is exercised via cwd
    monkeypatch.delenv("SILENTBLUE_OUTPUT_DIR", raising=False)
    harness_cwd = workspace["root"] / "harness_workdir"
    harness_cwd.mkdir()

    repo_a = workspace["root"] / "team_a" / "service"
    repo_b = workspace["root"] / "team_b" / "service"
    repo_a.mkdir(parents=True)
    repo_b.mkdir(parents=True)
    (repo_a / "app.py").write_text(
        'def view(request, conn):\n    conn.execute("SELECT * FROM a WHERE x = " + request.args.get("x"))\n',
        encoding="utf-8",
    )
    (repo_b / "app.py").write_text("x = 1\n", encoding="utf-8")

    before_a = sorted(p.name for p in repo_a.iterdir())
    before_b = sorted(p.name for p in repo_b.iterdir())

    res_a = run_scan(repo=repo_a, state_dir=workspace["state"], cwd=harness_cwd)
    res_b = run_scan(repo=repo_b, state_dir=workspace["state"], cwd=harness_cwd)

    # Both target repositories must remain 100% untouched (no security-scan/, no manifests, no dotfiles)
    assert sorted(p.name for p in repo_a.iterdir()) == before_a
    assert sorted(p.name for p in repo_b.iterdir()) == before_b
    assert not list(harness_cwd.glob("run_manifest_*.json"))

    # First repo gets ./scans/service/, second colliding name gets ./scans/service-<hash>/
    slot_a = harness_cwd / "scans" / "service"
    assert (slot_a / "security-scan" / "findings.json").is_file()
    assert (slot_a / "security-scan" / "latest.html").is_file()
    assert list(slot_a.glob("run_manifest_*.json"))
    assert Path(res_a.findings_path).parent == slot_a / "security-scan"

    slot_b = Path(res_b.findings_path).parent.parent
    assert slot_b.parent == harness_cwd / "scans"
    assert slot_b != slot_a
    assert slot_b.name.startswith("service-")
    assert list(slot_b.glob("run_manifest_*.json"))


def test_no_syntax_warning_on_invalid_escape_sequences_in_target_repo(workspace):
    import warnings
    from silentblue.graph import build_graph
    from silentblue.models import ScopeConfig
    from silentblue.reviewlist import build_review_list
    from silentblue.scope import collect_scope

    repo = workspace["repo"]
    # Put non-raw regex escape sequences on line 77 in both Python and JS files
    padding = "\n" * 76
    (repo / "legacy_regex.py").write_text(
        padding + 'PATTERN = "\\s+\\d+\\w+\\.py"\ndef run(request, conn):\n    conn.execute("SELECT * FROM t WHERE k = " + request.args.get("k"))\n',
        encoding="utf-8",
    )
    (repo / "client_regex.js").write_text(
        padding + 'const re = "\\s+\\d+";\nlocalStorage.setItem("authToken", token);\n',
        encoding="utf-8",
    )

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", SyntaxWarning)
        scope = collect_scope(repo, ScopeConfig())
        build_graph(repo, scope)
        build_review_list(repo, scope, workspace["state"])
        res = run_scan(repo=repo, state_dir=workspace["state"], manifest_dir=workspace["manifests"])

    syntax_warnings = [w for w in caught if issubclass(w.category, SyntaxWarning)]
    assert syntax_warnings == [], f"Unexpected SyntaxWarnings: {[str(w.message) for w in syntax_warnings]}"
    assert res.exit_code == 1


def test_large_repo_report_puts_findings_first_and_rolls_up_coverage_in_appendix(tmp_path):
    from silentblue.models import CoverageLedger, CoverageRow, DroppedFinding, FinalReport, Metrics
    from silentblue.reading import render_html, render_markdown, render_pdf

    rows = [
        CoverageRow(
            path=f"pkg_{i % 12}/mod_{i}.py",
            language="python",
            families=["injection", "secrets"],
            model_state="read" if i < 50 else "unread",
        )
        for i in range(500)
    ]
    unread = [row.path for row in rows if row.model_state == "unread"]
    findings = [
        Finding(
            case_id="sb1_" + f"{1:032x}",
            number=1,
            rule_id="unsafe-deserialization",
            control_family="deserialization",
            severity="high",
            title="Decoder can construct objects.",
            file="pkg_0/mod_0.py",
            line=10,
            description="This line passes data into pickle.loads. The entry point is load_payload.",
            remediation="Replace pickle.loads with json.loads.\n\n```python\nimport json\n\ndata = json.loads(raw_payload)\n```",
            snippet="data = pickle.loads(request.data)",
            confidence=0.9,
            cvss_score=8.8,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
            cvss_version="3.1",
            role="product",
        ),
        *[
            Finding(
                case_id="sb1_" + f"{i + 10:032x}",
                number=i + 2,
                rule_id="hardcoded-secret",
                control_family="secrets",
                severity="info",
                title="Test token in fixture.",
                file=f"tests/test_{i}.py",
                line=3,
                description="Test secret.",
                remediation="Test or local probe path. Confirm this exercises local fixtures only.",
                snippet='token = "[REDACTED]"',
                confidence=0.8,
                verdict="hygiene",
                role="test",
            )
            for i in range(35)
        ],
    ]
    dropped = [
        DroppedFinding(rule_id="sql-unparameterized", file=f"pkg_1/mod_{i}.py", line=4, reason="bound_parameter")
        for i in range(60)
    ]
    report = FinalReport(
        version="0.9.6",
        repo_name="largerepo",
        profile="assess",
        stop_after="d9",
        generated_at="2026-12-11T00:00:00Z",
        summary="Scanned 500 files.",
        stages={"d0": "completed", "d9": "completed"},
        metrics=Metrics(
            files=500,
            bytes=250_000,
            languages={"python": 500},
            primary_language="python",
            manifests=[],
            control_hints=[],
            findings=len(findings),
            dropped=len(dropped),
            model_paths=500,
            model_paths_read=50,
            model_review="incomplete",
        ),
        findings=findings,
        dropped=dropped,
        coverage=CoverageLedger(saturated=True, model_saturated=False, rows=rows, unread=unread, stop="budget"),
    )

    md = render_markdown(report)
    html = render_html(report)
    pdf = render_pdf(report)

    # 1. Findings appear BEFORE Appendix; no raw file dump in Review or Scope
    assert md.index("## Summary") < md.index("## Findings") < md.index("## Appendix")
    front = md.split("## Findings", 1)[0]
    assert "pkg_7/mod_295.py" not in front
    assert "450 review paths remain unread" in front

    # 2. PDF stays compact (nowhere near 200 pages!) even with 500 files & 450 unread paths
    page_count = pdf.count(b"/Type /Page ")
    assert page_count <= 20, f"Expected compact PDF, got {page_count} pages"

    # 3. JSON serialization puts findings BEFORE dropped and coverage
    dumped_keys = list(report.model_dump(mode="json").keys())
    assert dumped_keys.index("findings") < dumped_keys.index("dropped")
    assert dumped_keys.index("findings") < dumped_keys.index("coverage")
    assert "Directory" in html and "pkg_0/" in html


def test_titles_have_no_period_and_descriptions_impacts_remediations_are_concrete(workspace):
    from silentblue.layout import finding_view

    repo = workspace["repo"]
    (repo / "loader.py").write_text(
        "import pickle\n"
        "import yaml\n\n"
        "def load_session(request, conn):\n"
        "    obj = pickle.loads(request.data)\n"
        '    conn.execute("SELECT * FROM users WHERE name = " + request.args.get("name"))\n'
        "    return obj\n\n"
        "def load_config(request):\n"
        "    cfg = yaml.load(request.form['cfg'])\n"
        "    return cfg\n",
        encoding="utf-8",
    )
    run_scan(repo=repo, state_dir=workspace["state"], manifest_dir=workspace["manifests"])
    report = _load_report(workspace)
    html = (workspace["out"] / "security-scan" / "latest.html").read_text(encoding="utf-8")
    md = (workspace["out"] / "security-scan" / "latest.md").read_text(encoding="utf-8")
    assert (workspace["out"] / "security-scan" / "coverage.json").is_file()

    assert len(report.findings) >= 3
    for idx, finding in enumerate(report.findings, start=1):
        # Titles never end with a period
        assert not finding.title.endswith("."), f"Title ended with period: {finding.title}"
        assert f"**Title:** {finding.title}\n" in md
        cli_text = "\n".join(finding_view(report.repo_name, idx, finding))
        assert f"  {finding.title}\n" in cli_text

        # Garbage boilerplate is completely gone and concrete code block is present
        assert "The evidence is the code to change" not in finding.remediation
        assert "Write the replacement in that file" not in finding.remediation
        assert "```" in finding.remediation

    deser_rows = [f for f in report.findings if f.rule_id == "unsafe-deserialization"]
    assert len(deser_rows) == 2
    for row in deser_rows:
        assert "A loader can turn a stream into objects." not in row.description
        assert "deserializer" in row.description.lower()
        why, impact = matter(row)
        assert why != row.description
        assert "remote code execution" in impact.lower() or "arbitrary" in impact.lower()
        assert not impact.startswith("The entry point is ")
        assert "The entry point is load_" in impact
    assert any("yaml.safe_load" in r.remediation for r in deser_rows)
    assert any("json.loads" in r.remediation for r in deser_rows)
    assert "<pre><code>" in html


