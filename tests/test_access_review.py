"""Access review, long-file sections, reachability, verification, and coverage."""

from __future__ import annotations

import json
from pathlib import Path

from silentblue.access import access_coverage, analyze_sources, path_packet, review_candidates
from silentblue.access_review import read_reply, reserved_calls
from silentblue.assess import _blocks_miss, _later_sections, _match_playbook, _threat_card
from silentblue.cost import estimate_spend, recommend_budget
from silentblue.detectors import detect
from silentblue.models import AppConfig, Finding, ScopeConfig
from silentblue.reach import apply_reach, product_gap
from silentblue.runner import estimate_repo, run_scan
from silentblue.runtime import StageContext
from silentblue.scope import collect_scope
from silentblue.threat import accept_model, access_from_reply, draft_from_findings, save_model, with_access
from silentblue.verify import verify_findings

OPEN_APP = '''from fastapi import FastAPI, Depends
from security import get_current_user
from store import browse

app = FastAPI()

@app.get("/health")
def health():
    return {"ok": True}

@app.get("/browse")
def browse_route(folder: str, user=Depends(get_current_user)):
    return browse(folder)
'''
STORE = '''from db import conn

def browse(folder):
    return conn.execute("SELECT body FROM uploads WHERE folder = %s", (folder,)).fetchall()
'''
GRADIO = '''import gradio as gr
from db import conn

def show():
    rows = conn.execute("SELECT * FROM customers").fetchall()
    return rows

with gr.Blocks() as demo:
    out = gr.Dataframe()
    demo.load(show, None, out)
demo.launch()
'''


class Client:
    def __init__(self, access=None):
        self.access = access
        self.prompts: list[str] = []

    def complete(self, system, user):
        self.prompts.append(user)
        if "Answer all three checks" in user and self.access is not None:
            return json.dumps(self.access)
        if '"keep"' in user or "keep" in user and "observations" not in user:
            return json.dumps({"keep": True})
        return json.dumps({"observations": []})


def _write(repo: Path, files: dict[str, str]):
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text, encoding="utf-8")
    return collect_scope(repo, ScopeConfig())


def _scan(ws, client=None):
    result = run_scan(repo=ws["repo"], state_dir=ws["state"], manifest_dir=ws["manifests"],
                      profile="assess" if client else "detect", client=client, formats={"json", "md", "html", "pdf"})
    return result, json.loads(Path(result.findings_path).read_text(encoding="utf-8"))


def _reply(**over):
    checks = {
        "authentication": {"status": "pass", "file": "main.py", "line": 12, "reason": "dependency"},
        "authorization": {"status": "not_applicable", "reason": "n/a"},
        "exposure": {"status": "not_applicable", "reason": "n/a"},
    }
    checks.update(over)
    return {"checks": checks}


GAP = {"status": "gap", "file": "store.py", "line": 4, "title": "Uploads listed for any folder",
       "impact": "Any signed-in user can list another user's uploads.", "recommendation": "Filter by owner."}


def test_access_review_runs_first_and_survives_a_short_budget(workspace, monkeypatch):
    _write(workspace["repo"], {"main.py": OPEN_APP, "store.py": STORE})
    monkeypatch.setenv("SILENTBLUE_MAX_CALLS", "2")
    client = Client(_reply(authorization=GAP))
    _, report = _scan(workspace, client)
    assert "Answer all three checks" in client.prompts[0]
    assert "store.py" in client.prompts[0] and "main.py" in client.prompts[0]
    gap = next(f for f in report["findings"] if f["rule_id"] == "assessment-idor")
    assert gap["verdict"] == "confirmed" and gap["severity"] == "high"
    assert "Request path: GET /browse (main.py:11)" in gap["description"]
    assert report["access"]["gaps"] == 1 and report["access"]["public"] == 1 and report["access"]["reviewed"] == 1


def test_reply_needs_every_check_and_real_citations():
    result = analyze_sources({"main.py": OPEN_APP, "store.py": STORE})
    item = review_candidates(result)[0]
    _, shown = path_packet(result, item)
    assert read_reply(json.dumps(_reply()), item, shown, result) == ("ok", [])
    assert read_reply('{"observations": []}', item, shown, result)[0].startswith("unknown")
    assert read_reply(json.dumps({"checks": {"exposure": {"status": "not_applicable"}}}), item, shown, result)[0].startswith("unknown")
    outcome, found = read_reply(json.dumps(_reply(exposure={**GAP, "line": 999})), item, shown, result)
    assert outcome.startswith("unknown") and not found


def test_budget_share_and_estimates(workspace):
    assert reserved_calls(100, 40, 0.25) == 10
    assert reserved_calls(3, 2, 0.25) == 1
    assert reserved_calls(3, 40, 0) == 0
    base = dict(profile="assess", source_files=8, max_calls=40, max_units=20, max_files_per_unit=4,
                max_excerpt_bytes=8000, provider="openai", model_name="gpt-6.1-terra")
    assert estimate_spend(**base, access_calls=5, section_calls=2).calls == estimate_spend(**base).calls + 7
    assert recommend_budget(source_files=8, access_candidates=5).assess_calls == recommend_budget(source_files=8).assess_calls + 5
    _write(workspace["repo"], {"main.py": OPEN_APP, "store.py": STORE})
    _, text = estimate_repo(repo=workspace["repo"], profile="assess")
    assert "access_review_calls: 1" in text


def test_long_files_are_read_in_sections_and_the_rest_reported(workspace):
    repo = workspace["repo"]
    body = "".join(f"value_{i} = 'some filler text for line {i}'\n" for i in range(1200))
    _write(repo, {"big.py": body})
    sections, unread = _later_sections(repo, ["big.py"], 8000, 3)
    assert len(sections) == 2 and unread["big.py"] > 300
    first_end = body.encode()[:8000].count(b"\n")
    assert sections[0][1]["big.py"] <= first_end  # overlaps the first excerpt
    result, report = _scan(workspace, Client())
    assert report["coverage"]["partial"]["big.py"] > 300
    assert any("read in part" in line for line in result.outcome)


def _model_finding(file, line, **kw):
    data = dict(rule_id="assessment-access-control", control_family="access-control", playbook="access-control",
                severity="high", title="No auth on dashboard", file=file, line=line, description="Anyone can load customers.",
                remediation="Add auth.", confidence=0.7, origin="assessment", verdict="confirmed")
    data.update(kw)
    return Finding(**data)


def test_access_findings_on_callbacks_stay_reachable(tmp_path):
    scope = _write(tmp_path, {"app.py": GRADIO})
    for line in (5, 6, 10):
        kept, _ = apply_reach(tmp_path, [_model_finding("app.py", line)], ["app.py"], scope=scope)
        assert product_gap(kept[0]) and "The entry point is show." in kept[0].description


def test_categories_and_miss_pass():
    for name in ("IDOR", "authorization", "Broken Access Control", "data exposure", "auth bypass"):
        assert _match_playbook(name) == "access-control"
    assert _match_playbook("authentication") == "authentication"
    assert _blocks_miss(_model_finding("a.py", 1))


def test_unrelated_finding_does_not_hide_a_handler_from_the_miss_pass(tmp_path):
    from silentblue.assess import _handler_files
    from silentblue.models import RunState

    scope = _write(tmp_path, {"app.py": GRADIO, "util.py": "x = 1\n"})
    other = _model_finding("app.py", 5, rule_id="assessment-injection", control_family="injection", playbook="injection")
    state = RunState(tool_version="t", run_id="r", repo=str(tmp_path), repo_name="r", started_at="now", stop_after="d9",
                     scope=scope, findings=[other])
    ctx = StageContext(AppConfig(profile="assess"), None)
    assert _handler_files(state, ctx) == {"app.py"}
    assert _handler_files(state.model_copy(update={"findings": [_model_finding("app.py", 5)]}), ctx) == set()


def test_verifier_sees_the_path_and_needs_a_control_to_dismiss(tmp_path):
    files = {"main.py": OPEN_APP.replace("folder: str", "doc_id: str").replace("browse(folder)", "browse(doc_id)"),
             "store.py": STORE.replace("folder", "doc_id")}
    scope = _write(tmp_path, files)
    found = [f for f in detect(tmp_path, scope)[0] if f.rule_id == "idor-missing-owner-check"]
    assert len(found) == 1

    def run(ref):
        class V:
            prompts = []

            def complete(self, system, user):
                self.prompts.append(user)
                return json.dumps({"verdict": "false_positive_pattern", "evidence_refs": [ref]})

        cfg = AppConfig(profile="assess", verify="on")
        v = V()
        out, _ = verify_findings(tmp_path, found, StageContext(cfg, v), scope=scope)
        return out[0].verification.verdict, v.prompts[0]

    verdict, prompt = run({"file": "store.py", "line": 4})
    assert verdict == "needs_verification"
    assert "request path" in prompt and "GET /browse" in prompt and '"description"' in prompt
    assert run({"file": "main.py", "line": 12})[0] == "false_positive_pattern"


def test_coverage_in_report_and_threat_model(workspace):
    _write(workspace["repo"], {"app.py": GRADIO, "Api.java": "@RestController class Api {}\n"})
    result, report = _scan(workspace)
    assert report["access"]["gaps"] == 1 and "Spring" in report["access"]["unsupported"]
    assert any("Access control 1 entry point" in line for line in result.outcome)
    md = (Path(result.report_dir) / "latest.md").read_text(encoding="utf-8")
    assert "Access control coverage" in md and "Spring" in md

    cov = access_coverage(analyze_sources({"main.py": OPEN_APP, "store.py": STORE}))
    model = with_access(draft_from_findings("repo", [], "now"), cov)
    model = access_from_reply(model, json.dumps({"private_data": ["uploads"]}))
    save_model(workspace["repo"], model)
    workspace["state"].mkdir(exist_ok=True)
    accept_model(workspace["repo"], workspace["state"], model)
    card = _threat_card(workspace["repo"], workspace["state"])
    assert "GET /health" in card and "uploads" in card and "authenticated users" in card
