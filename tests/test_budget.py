"""Measured budgets, the approval offer, resume after a budget stop, and case id collisions."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from silentblue.assess import _add_new
from silentblue.budget import BudgetPlan, Step, load_history, overloaded, record_history
from silentblue.model import ModelReply
from silentblue.models import FinalReport, Finding
from silentblue.rank import case_id_for, distinct_case_ids, prioritize
from silentblue.runner import estimate_repo, plan_budget, run_scan, saved_progress
from silentblue.session import run_session

SQL = 'def lookup(conn, name):\n    conn.execute("SELECT " + name)\n'


class Model:
    def __init__(self):
        self.calls = 0

    def complete(self, system, user):
        self.calls += 1
        if "needs_verification" in system + user:
            body = {"verdict": "needs_verification", "decision": "split_required", "rationale": "unclear"}
        else:
            body = {"observations": [], "keep": True}
        return ModelReply(json.dumps(body), input_tokens=2000, output_tokens=700)


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for key in ("SILENTBLUE_MAX_COST_USD", "SILENTBLUE_VERIFY_MODEL", "SILENTBLUE_VERIFY_PROVIDER"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("SILENTBLUE_MAX_CALLS", "40")
    monkeypatch.setenv("SILENTBLUE_WORKERS", "1")
    monkeypatch.setenv("SILENTBLUE_VERIFY", "auto")


def _repo(ws, count=12, gaps=2):
    for i in range(count):
        text = SQL if i < gaps else f"def total_{i}(a, b):\n    return a + b\n"
        (ws["repo"] / f"mod{i:02}.py").write_text(text, encoding="utf-8")
    return ws["repo"]


def _plan(ws, kind="assess"):
    return plan_budget(repo=ws["repo"], kind=kind, state_dir=ws["state"])


def _scan(ws, client=None, **kw):
    result = run_scan(repo=ws["repo"], state_dir=ws["state"], manifest_dir=ws["manifests"],
                      profile="assess" if client else "detect", client=client, formats={"json"}, **kw)
    assert result.findings_path, result.message
    return result, FinalReport.model_validate_json(Path(result.findings_path).read_text(encoding="utf-8"))


def _session(ws, client, lines):
    pending = iter([*lines, "/quit"])
    out: list[str] = []
    run_session(ws["repo"], state_dir=ws["state"], manifest_dir=ws["manifests"],
                reader=lambda: next(pending), writer=out.append, client=client)
    return "\n".join(out)


def _gap(line, rule="sql-unparameterized", **kw):
    return Finding(rule_id=rule, control_family="injection", severity="high", title="t", file="app.py",
                   line=line, description="d", remediation="r", snippet="s", confidence=0.8, **kw)


def test_many_findings_on_one_line_get_distinct_ids():
    ranked = prioritize([_gap(5) for _ in range(5)] + [_gap(6)])
    assert len({f.case_id for f in ranked}) == 6
    assert [f.case_id for f in prioritize([_gap(5) for _ in range(5)] + [_gap(6)])] == [f.case_id for f in ranked]


def test_carried_id_is_not_taken_by_a_new_finding():
    cid = case_id_for("app.py", 5, "sql-unparameterized")
    carried = _gap(7, origin="assessment", case_id=cid)
    ranked = prioritize([_gap(5), carried])
    assert next(f for f in ranked if f.origin == "assessment").case_id == cid
    assert len({f.case_id for f in ranked}) == 2
    fixed = distinct_case_ids([_gap(5), carried, carried])
    assert fixed[1].case_id == cid and len({f.case_id for f in fixed}) == 3
    rows: list[Finding] = []
    _add_new(rows, [_gap(n, origin="assessment", case_id=cid) for n in (2, 3, 4, 4)])
    assert len(rows) == 3 and len({f.case_id for f in rows}) == 3


@pytest.mark.parametrize("verify", ["auto", "off"])
def test_plan_covers_the_calls_a_scan_makes(workspace, monkeypatch, verify):
    monkeypatch.setenv("SILENTBLUE_VERIFY", verify)
    _repo(workspace)
    (workspace["repo"] / "long.py").write_text("".join(f"value_{i} = {i}\n" for i in range(1200)), encoding="utf-8")
    plan = _plan(workspace)
    steps = {s.name: s.calls for s in plan.steps}
    assert steps["file review"] == 4 and steps["long files"] >= 1
    counted = sum(s.calls for s in plan.steps if not s.assumed)
    model = Model()
    _scan(workspace, model)
    assert counted == model.calls <= plan.recommended


def test_verify_plan_counts_findings_left(workspace):
    _repo(workspace, gaps=3)
    _, report = _scan(workspace)
    plan = _plan(workspace, "verify")
    assert plan.expected == len(report.findings) > 0


def test_resume_plan_counts_only_new_calls_and_finishes(workspace, monkeypatch):
    _repo(workspace)
    monkeypatch.setenv("SILENTBLUE_MAX_CALLS", "2")
    result, report = _scan(workspace, Model())
    assert report.coverage.unread
    plan = _plan(workspace, "resume")
    assert plan.kind == "resume" and plan.spent_calls == 2 and plan.short
    assert plan.recommended == plan.expected + plan.headroom
    assert {s.name: s.calls for s in plan.steps}["file review"] == 1
    text = "\n".join(result.outcome)
    assert "Stopped in file review with 8 of 12 files read" in text and "2 of 2 allowed" in text
    assert f"--resume --max-calls {plan.recommended}" in "\n".join(result.outcome_cli)
    model = Model()
    _, report = _scan(workspace, model, resume=True, max_calls=plan.recommended)
    assert not report.coverage.unread and report.coverage.miss == "finished"
    assert report.verification_summary.status == "completed"
    assert report.metrics.model_calls == 2 + model.calls


@pytest.mark.parametrize("verify", ["auto", "off"])
def test_one_call_at_a_time_repeats_nothing(workspace, monkeypatch, verify):
    monkeypatch.setenv("SILENTBLUE_VERIFY", verify)
    _repo(workspace, count=6, gaps=2)
    (workspace["repo"] / "long.py").write_text("".join(f"value_{i} = {i}\n" for i in range(1200)), encoding="utf-8")
    whole = Model()
    _scan(workspace, whole, fresh=True)
    model = Model()
    _scan(workspace, model, fresh=True, max_calls=1)
    for _ in range(whole.calls + 2):
        if not saved_progress(repo=workspace["repo"], state_dir=workspace["state"]):
            break
        _scan(workspace, model, resume=True, max_calls=1)
    assert not saved_progress(repo=workspace["repo"], state_dir=workspace["state"])
    assert model.calls == whole.calls


def test_a_decided_cluster_is_not_asked_again(workspace):
    from silentblue.models import AppConfig
    from silentblue.runtime import StageContext
    from silentblue.verify import verify_findings, verify_workload

    _repo(workspace, count=6, gaps=6)
    rows = [_gap(2, role="product").model_copy(update={"file": f"mod{i:02}.py", "case_id": f"sb1_{i:032x}"}) for i in range(6)]
    cfg = AppConfig(profile="assess", verify="on")
    cfg.model.max_calls, cfg.budgets.workers = 3, 1
    assert verify_workload(workspace["repo"], rows)[0] == 1
    rows, summary = verify_findings(workspace["repo"], rows, StageContext(cfg, Model()))
    assert summary.status == "partial" and verify_workload(workspace["repo"], rows) == (0, 4, 0)
    cfg.model.max_calls = 40
    model = Model()
    rows, summary = verify_findings(workspace["repo"], rows, StageContext(cfg, model))
    assert model.calls == 4 and all(f.verification for f in rows)


def test_resume_without_a_saved_run_spends_nothing(workspace):
    _repo(workspace, count=1)
    model = Model()
    result = run_scan(repo=workspace["repo"], state_dir=workspace["state"], manifest_dir=workspace["manifests"],
                      profile="assess", client=model, resume=True)
    assert result.exit_code == 2 and "nothing to resume" in result.message and model.calls == 0
    assert "Continue" not in _session(workspace, model, ["/scan resume"])


def test_resume_reopens_a_stopped_miss_pass(workspace, monkeypatch):
    _repo(workspace)
    monkeypatch.setenv("SILENTBLUE_MAX_CALLS", "4")
    _, report = _scan(workspace, Model())
    assert report.coverage.miss == "stopped"
    plan = _plan(workspace, "resume")
    names = {s.name for s in plan.steps}
    assert "miss pass" in names and "file review" not in names and plan.spent_calls == 4
    monkeypatch.setenv("SILENTBLUE_MAX_CALLS", str(plan.recommended))
    _, report = _scan(workspace, Model(), resume=True)
    assert report.coverage.miss == "finished"


def test_resume_keeps_recorded_verdicts(workspace, monkeypatch):
    _repo(workspace, count=1, gaps=1)
    (workspace["repo"] / "tls.py").write_text("import requests\n\ndef get(u):\n    return requests.get(u, verify=False)\n")
    (workspace["repo"] / "run.py").write_text("def run(expr):\n    return eval(expr)\n")
    before = sum(s.calls for s in _plan(workspace).steps if not s.verify)
    monkeypatch.setenv("SILENTBLUE_MAX_CALLS", str(before + 1))
    _, report = _scan(workspace, Model())
    done = [f for f in report.findings if f.verification]
    assert len(done) == 1 and report.verification_summary.status == "partial"
    plan = _plan(workspace, "resume")
    monkeypatch.setenv("SILENTBLUE_MAX_CALLS", str(plan.recommended))
    model = Model()
    _, report = _scan(workspace, model, resume=True)
    assert model.calls == len(report.findings) - 1
    assert all(f.verification for f in report.findings)


def test_session_applies_an_approved_budget(workspace, monkeypatch):
    _repo(workspace)
    monkeypatch.setenv("SILENTBLUE_MAX_CALLS", "2")
    plan = _plan(workspace)
    model = Model()
    text = _session(workspace, model, ["/scan assess", "yes", "yes"])
    assert f"Use max_calls={plan.recommended} and workers=4 for this session? yes/no" in text
    assert os.environ["SILENTBLUE_MAX_CALLS"] == str(plan.recommended)
    assert os.environ["SILENTBLUE_WORKERS"] == "4"
    assert 2 < model.calls <= plan.recommended


def test_declined_budget_is_kept_and_the_rest_is_offered_later(workspace, monkeypatch):
    _repo(workspace)
    monkeypatch.setenv("SILENTBLUE_MAX_CALLS", "2")
    model = Model()
    text = _session(workspace, model, ["/scan assess", "no", "yes", "no"])
    assert "Keeping the current budget." in text and model.calls == 2
    assert "The budget ran out and progress is saved." in text and "Budget for resume" in text
    assert os.environ["SILENTBLUE_MAX_CALLS"] == "2"
    text = _session(workspace, model, ["/status", "/scan assess", "no", "no", "/scan resume 3", "yes", "no"])
    assert "unfinished assess" in text and "Continuing here discards it." in text
    assert model.calls == 5
    text = _session(workspace, model, ["/scan resume", "yes"])
    assert "Budget for resume" in text and model.calls > 5
    assert os.environ["SILENTBLUE_MAX_CALLS"] == "2"


def test_offer_after_a_run_can_be_accepted_or_skipped(workspace, monkeypatch):
    _repo(workspace)
    monkeypatch.setenv("SILENTBLUE_MAX_CALLS", "2")
    model = Model()
    text = _session(workspace, model, ["/scan assess", "no", "yes", "/status"])
    assert "Cancelled." not in text and model.calls == 2
    text = _session(workspace, model, ["/scan assess", "no", "yes", "1", "yes"])
    assert "Continuing with up to 1 more calls." in text and model.calls > 5


def test_pinned_workers_and_larger_budgets_are_kept(workspace):
    _repo(workspace)
    text = _session(workspace, Model(), ["/budget workers 1", "/budget apply", "/scan assess", "no"])
    assert "Use max_calls" not in text and "Budget for assess" in text
    assert os.environ["SILENTBLUE_MAX_CALLS"] == "40" and os.environ["SILENTBLUE_WORKERS"] == "1"


def test_history_refines_the_plan(workspace):
    _repo(workspace, count=24, gaps=0)
    _scan(workspace, Model())
    plan = _plan(workspace)
    assert plan.output_per_call == 700 and "last assess run" in plan.basis
    assert load_history(workspace["state"])["models"]
    assert overloaded(["timeout"] * 3, 10) and not overloaded(["timeout"], 10)
    record_history(workspace["state"], workspace["repo"], model=f"{plan.provider}/{plan.model}",
                   workers=8, overloaded=True)
    assert _plan(workspace).workers == 4
    _, text = estimate_repo(repo=workspace["repo"], profile="assess", state_dir=workspace["state"])
    assert "assumed_output_tokens_per_call: 700" in text


def _big_plan(**kw):
    base = dict(kind="assess", steps=(Step("file review", 25_000, 100),), provider="p", model="m",
                verify_provider="p", verify_model="m", output_per_call=10, verify_output_per_call=10,
                current_calls=10_000, current_workers=4, workers=4)
    return BudgetPlan(**{**base, **kw})


def test_budgets_above_ten_thousand_calls(workspace, monkeypatch):
    from silentblue.errors import UsageError
    from silentblue.models import AppConfig, ModelConfig
    from silentblue.runner import _apply_budget_env

    plan = _big_plan(kind="resume", spent_calls=10_000)
    assert plan.short and plan.recommended == 25_000
    assert "SILENTBLUE_MAX_COST_USD" in "\n".join(plan.lines())
    assert ModelConfig(max_calls=35_000).max_calls == 35_000
    monkeypatch.setenv("SILENTBLUE_MAX_CALLS", "35000")
    assert _apply_budget_env(AppConfig()).model.max_calls == 35_000
    for key, bad in (("SILENTBLUE_MAX_CALLS", "0"), ("SILENTBLUE_WORKERS", "99"), ("SILENTBLUE_MAX_COST_USD", "nan")):
        with monkeypatch.context() as m:
            m.setenv(key, bad)
            with pytest.raises(UsageError, match=key):
                _apply_budget_env(AppConfig())
    _repo(workspace, count=1)
    _session(workspace, Model(), ["/budget max_calls 20000"])
    assert os.environ["SILENTBLUE_MAX_CALLS"] == "20000"


def test_cost_ceiling_is_named_when_it_stops_a_run(workspace, monkeypatch):
    _repo(workspace)
    monkeypatch.setenv("SILENTBLUE_MAX_COST_USD", "0.001")
    result, report = _scan(workspace, Model())
    assert report.coverage.unread
    text = "\n".join(result.outcome)
    assert "cost ceiling ($0.001)" in text and "/scan resume continues" in text
    assert "will stop the run early" in "\n".join(_plan(workspace, "resume").lines())
    model = Model()
    _scan(workspace, model, resume=True)
    assert model.calls == 1


def test_recommended_budget_covers_every_access_candidate():
    plan = BudgetPlan(kind="assess", steps=(Step("file review", 4, 100),), provider="p", model="m",
                      verify_provider="p", verify_model="m", output_per_call=10, verify_output_per_call=10,
                      current_calls=10, current_workers=4, workers=4, access_candidates=30, access_later=12)
    assert plan.access_calls(plan.recommended) == 30
    assert plan.estimate().calls <= 10
