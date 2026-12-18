"""Tests for the second-layer verification agent and host evidence gate."""

from __future__ import annotations

from datetime import datetime, timezone
import json

from silentblue.cluster import assign_clusters, distribution
from silentblue.models import (
    AppConfig,
    Finding,
    ModelConfig,
    RunState,
    VerificationRecord,
    VerificationRef,
)
from silentblue.reach import product_gap
from silentblue.report import build_report, write_report
from silentblue.runtime import StageContext
from silentblue.verify import _build_summary, verify_findings, verify_model_config


class _ScriptedClient:
    def __init__(self, replies: list[dict]):
        self._replies = list(replies)
        self.calls: list[dict[str, str]] = []

    def complete(self, system: str, user: str) -> str:
        self.calls.append({"system": system, "user": user})
        payload = self._replies.pop(0) if self._replies else {"verdict": "needs_verification"}
        return json.dumps(payload)


def _finding(
    path: str,
    line: int,
    rule_id: str,
    snippet: str,
    *,
    severity: str = "high",
    verdict: str = "detector",
    role: str = "product",
    case_id: str | None = None,
) -> Finding:
    return Finding(
        case_id=case_id or f"sb1_{abs(hash((path, line, rule_id))) % (16**32):032x}",
        rule_id=rule_id,
        control_family="injection",
        title=rule_id,
        severity=severity,  # type: ignore[arg-type]
        file=path,
        line=line,
        snippet=snippet,
        description=f"Test finding for {rule_id}.",
        remediation="Fix it.",
        confidence=0.9,
        verdict=verdict,  # type: ignore[arg-type]
        role=role,  # type: ignore[arg-type]
    )


def _state(repo: str = ".", **extra) -> RunState:
    return RunState(
        tool_version="0.9.6",
        run_id="run-test",
        repo=repo,
        repo_name="repo",
        started_at="2026-12-16T12:00:00Z",
        stop_after="d9",
        **extra,
    )


def _ctx(client: _ScriptedClient) -> StageContext:
    cfg = AppConfig(profile="assess", verify="on")
    cfg.model.max_calls = 40
    cfg.budgets.workers = 1
    ctx = StageContext(cfg, client)  # type: ignore[arg-type]
    ctx.state = _state()
    return ctx


def test_verify_model_config_prefers_verify_env(monkeypatch):
    base = ModelConfig(provider="openai", name="gpt-4o-mini", api_key="sk-base")
    monkeypatch.setenv("SILENTBLUE_VERIFY_PROVIDER", "anthropic")
    monkeypatch.setenv("SILENTBLUE_VERIFY_MODEL", "claude-opus-5-5")
    monkeypatch.setenv("SILENTBLUE_VERIFY_API_KEY", "sk-verify-dummy")
    resolved = verify_model_config(base)
    assert resolved.provider == "anthropic"
    assert resolved.name == "claude-opus-5-5"
    assert resolved.api_key == "sk-verify-dummy"


def test_cli_no_verify_flag_disables_verify_override(tmp_path, monkeypatch):
    from typer.testing import CliRunner
    from silentblue.cli import app

    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setenv("SILENTBLUE_VERIFY", "on")
    res = CliRunner().invoke(app, ["estimate", "--repo", str(tmp_path), "--no-verify"])
    assert res.exit_code == 0, res.output
    assert "verify_calls: 0" in res.output


def test_host_gate_blocks_dismissal_without_verified_packet_citation(tmp_path):
    (tmp_path / "app.py").write_text("import requests\nrequests.get(url, verify=False)\n", encoding="utf-8")
    f = _finding("app.py", 2, "tls-verify-disabled", "requests.get(url, verify=False)", severity="medium")
    client = _ScriptedClient([
        {
            "verdict": "false_positive_pattern",
            "rationale": "Looks safe to me.",
            "evidence_refs": [{"file": "app.py", "line": 999, "note": "nonexistent"}],
        }
    ])
    updated, summary = verify_findings(tmp_path, [f], _ctx(client), model_label="fake")
    rec = updated[0].verification
    assert rec is not None
    assert rec.verdict == "needs_verification"
    assert summary.needs_verification == 1
    assert product_gap(updated[0]) is True


def test_host_gate_accepts_cited_dismissal_and_removes_from_product_gap(tmp_path):
    (tmp_path / "app.py").write_text("import re\nm = re.compile('a').exec(s)\n", encoding="utf-8")
    f = _finding("app.py", 2, "dynamic-eval", "m = re.compile('a').exec(s)")
    client = _ScriptedClient([
        {
            "verdict": "false_positive_pattern",
            "rationale": "Regex exec method call, not dynamic code execution.",
            "evidence_refs": [{"file": "app.py", "line": 2, "note": "re.compile.exec"}],
        }
    ])
    updated, summary = verify_findings(tmp_path, [f], _ctx(client), model_label="fake")
    rec = updated[0].verification
    assert rec is not None
    assert rec.verdict == "false_positive_pattern"
    assert summary.dismissed == 1
    assert product_gap(updated[0]) is False


def test_host_gate_never_dismisses_live_secret(tmp_path):
    secret = "AKIA" + "IOSFODNN7REALKEY"
    (tmp_path / "cfg.py").write_text(f'AWS_KEY = "{secret}"\n', encoding="utf-8")
    f = _finding("cfg.py", 1, "hardcoded-secret", f'AWS_KEY = "{secret}"', severity="critical")
    client = _ScriptedClient([
        {
            "verdict": "false_positive_pattern",
            "rationale": "Just a demo key.",
            "evidence_refs": [{"file": "cfg.py", "line": 1, "note": "AWS_KEY"}],
        }
    ])
    updated, _summary = verify_findings(tmp_path, [f], _ctx(client), model_label="fake")
    assert updated[0].verification is not None
    assert updated[0].verification.verdict == "confirmed_actionable"
    assert product_gap(updated[0]) is True


def test_host_gate_escalates_latent_with_citation_and_recomputes_cvss(tmp_path):
    (tmp_path / "svc.py").write_text("def handle(req):\n    eval(req.body)\n", encoding="utf-8")
    f = _finding("svc.py", 2, "dynamic-eval", "eval(req.body)", severity="low", verdict="latent")
    assert product_gap(f) is False
    client = _ScriptedClient([
        {
            "verdict": "escalated_from_latent",
            "priority": "P1",
            "rationale": "Directly evaluates req.body inside request handler.",
            "evidence_refs": [{"file": "svc.py", "line": 2, "note": "eval(req.body)"}],
            "proposed_cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        }
    ])
    updated, summary = verify_findings(tmp_path, [f], _ctx(client), model_label="fake")
    rec = updated[0].verification
    assert rec is not None
    assert rec.verdict == "escalated_from_latent"
    assert rec.proposed_cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert updated[0].cvss_score == 9.8
    assert summary.escalated_from_latent == 1
    assert product_gap(updated[0]) is True


def test_need_context_performs_single_extra_hop(tmp_path):
    (tmp_path / "helper.py").write_text("def is_safe(x):\n    return x in {'a', 'b'}\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("from helper import is_safe\nif is_safe(x):\n    eval(x)\n", encoding="utf-8")
    f = _finding("app.py", 3, "dynamic-eval", "eval(x)")
    client = _ScriptedClient([
        {
            "verdict": "needs_verification",
            "rationale": "Need to inspect helper.is_safe.",
            "need_context": [{"file": "helper.py", "symbol": "is_safe"}],
        },
        {
            "verdict": "low_risk_hygiene",
            "rationale": "Guarded by strict allowlist in helper.py.",
            "evidence_refs": [{"file": "helper.py", "line": 2, "note": "allowlist check"}],
        },
    ])
    updated, _summary = verify_findings(tmp_path, [f], _ctx(client), model_label="fake")
    assert len(client.calls) == 2
    assert updated[0].verification is not None
    assert updated[0].verification.verdict == "low_risk_hygiene"


def test_cluster_sampling_applies_verdict_across_four_or_more_rows(tmp_path):
    findings = []
    for i in range(4):
        rel = f"mod_{i}.py"
        (tmp_path / rel).write_text("db.Exec('SELECT 1')\n", encoding="utf-8")
        findings.append(_finding(rel, 1, "dynamic-eval", "db.Exec('SELECT 1')"))
    client = _ScriptedClient([
        {
            "decision": "bulk_dismiss",
            "verdict": "false_positive_pattern",
            "rationale": "All calls are SQL db.Exec receiver calls.",
            "evidence_refs": [{"file": "mod_0.py", "line": 1, "note": "db.Exec"}],
            "defect_hint": "Exclude method receivers from _EVAL.",
        }
    ])
    updated, summary = verify_findings(tmp_path, findings, _ctx(client), model_label="fake")
    assert len(client.calls) == 1
    assert summary.clusters_evaluated == 1
    assert summary.bulk_triaged == 4
    assert all(item.verification and item.verification.verdict == "false_positive_pattern" for item in updated)
    assert summary.defect_hints


def test_report_renders_verification_section_and_sarif_suppressions(tmp_path):
    repo = tmp_path / "repo"
    out = tmp_path / "out"
    repo.mkdir()
    (repo / "app.py").write_text("db.Exec('SELECT 1')\nrequests.get(u, verify=False)\n", encoding="utf-8")
    f_dismissed = _finding("app.py", 1, "dynamic-eval", "db.Exec('SELECT 1')")
    f_dismissed = f_dismissed.model_copy(
        update={
            "verification": VerificationRecord(
                verdict="false_positive_pattern",
                rationale="Method call, not eval.",
                defect_hint="Check receiver prefix",
                evidence_refs=[VerificationRef(file="app.py", line=1, note="db.Exec")],
            )
        }
    )
    f_confirmed = _finding("app.py", 2, "tls-verify-disabled", "requests.get(u, verify=False)", severity="medium")
    f_confirmed = f_confirmed.model_copy(
        update={
            "verification": VerificationRecord(
                verdict="confirmed_actionable",
                priority="P1",
                rationale="TLS verification disabled on outbound call.",
                evidence_refs=[VerificationRef(file="app.py", line=2, note="verify=False")],
            )
        }
    )
    items = assign_clusters([f_dismissed, f_confirmed])
    summary = _build_summary(
        items,
        dist=distribution(items),
        status="completed",
        model="fake",
        clusters_evaluated=0,
        bulk_triaged=0,
        calls=2,
    )
    state = _state(
        repo=str(repo),
        findings=items,
        reach_applied=True,
        verify_status="completed",
        verification_summary=summary,
    )
    report = build_report(state, stages={}, profile="assess", output_dir=out)
    out_dir = write_report(
        report,
        repo,
        "security-scan",
        datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc),
        formats={"json", "md", "sarif"},
        output_dir=out,
    ).parent
    md = (out_dir / "latest.md").read_text(encoding="utf-8")
    sarif_files = list(out_dir.glob("*.sarif"))
    assert sarif_files
    sarif = json.loads(sarif_files[0].read_text(encoding="utf-8"))
    data = json.loads((out_dir / "findings.json").read_text(encoding="utf-8"))

    assert data["schema_version"] == "1.2"
    assert data["verification_summary"]["reviewed"] == 2
    assert data["verification_summary"]["dismissed"] == 1
    assert "## Verification" in md
    assert "P1" in md
    results = sarif["runs"][0]["results"]
    dismissed_sarif = [r for r in results if r["ruleId"] == "dynamic-eval"][0]
    assert "suppressions" in dismissed_sarif


def test_verify_publishes_progress_and_status(tmp_path):
    (tmp_path / "app.py").write_text("import re\nm = re.compile('a').exec(s)\n", encoding="utf-8")
    f = _finding("app.py", 2, "dynamic-eval", "m = re.compile('a').exec(s)")
    client = _ScriptedClient(
        [
            {
                "verdict": "false_positive_pattern",
                "rationale": "Regex exec method call, not dynamic code execution.",
                "evidence_refs": [{"file": "app.py", "line": 2, "note": "re.compile.exec"}],
            }
        ]
    )
    ctx = _ctx(client)
    progress: list[dict] = []
    status: list[str] = []
    ctx.on_progress = progress.append
    ctx.on_status = status.append
    verify_findings(tmp_path, [f], ctx, model_label="fake")
    stages = [item.get("stage") for item in progress]
    assert "verify findings" in stages
    assert "verify done" in stages
    assert any(item.get("units_total", 0) >= 1 for item in progress)
    assert any(line.startswith("verify ") for line in status)
    assert any("calling model" in line or "building packet" in line for line in status)


def test_map_work_yields_as_each_worker_finishes():
    import time
    from silentblue.assess import _map_work

    ctx = _ctx(_ScriptedClient([]))
    ctx.config.budgets.workers = 2
    seen: list[int] = []

    def worker(item: int) -> int:
        time.sleep(0.05 if item == 1 else 0.01)
        return item

    for value in _map_work(ctx, [1, 2, 3], worker):
        seen.append(value)
        if len(seen) == 1:
            assert value in {2, 3}
    assert sorted(seen) == [1, 2, 3]
