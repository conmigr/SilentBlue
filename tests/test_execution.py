"""Request paths that reach code execution, across files and similar sinks."""

from __future__ import annotations

import json
from pathlib import Path

from silentblue.detectors import detect
from silentblue.models import ScopeConfig
from silentblue.reach import apply_reach, product_gap
from silentblue.refresh import run_refresh
from silentblue.report import build_report
from silentblue.runner import run_scan
from silentblue.scope import collect_scope


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


def _detect(root: Path):
    scope = collect_scope(root, ScopeConfig())
    findings, _ = detect(root, scope)
    kept, _ = apply_reach(root, findings, [item.path for item in scope.files], scope=scope)
    return kept


def _execution(findings):
    return [item for item in findings if item.rule_id == "request-reaches-code-execution"]


_FLASK = "from flask import Flask, request\napp = Flask(__name__)\n"


def test_unauthenticated_eval_is_critical(tmp_path):
    _write(
        tmp_path,
        {
            "app.py": _FLASK
            + "@app.route('/run', methods=['POST'])\n"
            + "def run():\n"
            + "    eval(request.data)\n"
        },
    )
    hits = _execution(_detect(tmp_path))
    assert len(hits) == 1
    assert hits[0].severity == "critical"
    assert hits[0].cvss_score == 9.8
    assert "PR:N" in hits[0].cvss_vector
    assert product_gap(hits[0])
    assert "Request path:" in hits[0].description


def test_authenticated_eval_stays_high(tmp_path):
    _write(
        tmp_path,
        {
            "app.py": "from flask import Flask, request, abort\napp = Flask(__name__)\n"
            + "@app.route('/run', methods=['POST'])\n"
            + "def run():\n"
            + "    if not request.headers.get('Authorization'):\n"
            + "        abort(401)\n"
            + "    eval(request.data)\n"
        },
    )
    hits = _execution(_detect(tmp_path))
    assert len(hits) == 1
    assert hits[0].severity == "high"
    assert hits[0].cvss_score == 8.8
    assert "PR:L" in hits[0].cvss_vector


def test_cross_file_exec_is_critical(tmp_path):
    _write(
        tmp_path,
        {
            "app.py": _FLASK
            + "from runner import run_code\n"
            + "@app.route('/run', methods=['POST'])\n"
            + "def run():\n"
            + "    payload = request.get_json()\n"
            + "    run_code(payload.get('code'))\n",
            "runner.py": "def run_code(code):\n    exec(code)\n",
        },
    )
    hits = _execution(_detect(tmp_path))
    assert hits
    assert hits[0].file == "runner.py"
    assert hits[0].severity == "critical"
    assert hits[0].cvss_score == 9.8


def test_worker_message_exec_is_critical(tmp_path):
    _write(
        tmp_path,
        {
            "app.py": _FLASK
            + "from worker import submit\n"
            + "@app.route('/internal/run', methods=['POST'])\n"
            + "def execute():\n"
            + "    payload = request.get_json()\n"
            + "    code = payload.get('code')\n"
            + "    submit(code)\n",
            "worker.py": (
                "def submit(code):\n"
                "    command = {'code': code}\n"
                "    handle(command)\n"
                "def handle(command):\n"
                "    code = command.get('code')\n"
                "    exec(code)\n"
            ),
        },
    )
    hits = _execution(_detect(tmp_path))
    assert hits
    assert any(item.file == "worker.py" and item.severity == "critical" for item in hits)


def test_similar_sinks_on_open_routes_are_critical(tmp_path):
    _write(
        tmp_path,
        {
            "app.py": _FLASK
            + "import os, pickle, yaml\n"
            + "from jinja2 import Template\n"
            + "@app.route('/load', methods=['POST'])\n"
            + "def load():\n"
            + "    pickle.loads(request.data)\n"
            + "@app.route('/shell', methods=['POST'])\n"
            + "def shell():\n"
            + "    os.system(request.data)\n"
            + "@app.route('/render', methods=['POST'])\n"
            + "def render():\n"
            + "    Template(request.data)\n"
            + "@app.route('/yaml', methods=['POST'])\n"
            + "def load_yaml():\n"
            + "    yaml.load(request.data)\n"
        },
    )
    hits = _execution(_detect(tmp_path))
    assert len(hits) >= 4
    assert all(item.severity == "critical" and item.cvss_score == 9.8 for item in hits)


def test_open_data_route_is_not_code_execution(tmp_path):
    _write(
        tmp_path,
        {
            "app.py": _FLASK
            + "@app.route('/items', methods=['GET'])\n"
            + "def items():\n"
            + "    return {'items': []}\n"
        },
    )
    findings = _detect(tmp_path)
    assert _execution(findings) == []


def test_literal_eval_is_not_a_request_execution(tmp_path):
    _write(
        tmp_path,
        {
            "app.py": _FLASK
            + "@app.route('/run', methods=['POST'])\n"
            + "def run():\n"
            + "    eval('1+1')\n"
            + "    return request.data\n"
        },
    )
    assert _execution(_detect(tmp_path)) == []


def test_refresh_adds_critical_execution_finding(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    _write(
        repo,
        {
            "app.py": _FLASK
            + "@app.route('/run', methods=['POST'])\n"
            + "def run():\n"
            + "    eval(request.data)\n"
        },
    )
    scans = tmp_path / "scans"
    monkeypatch.setenv("SILENTBLUE_OUTPUT_DIR", str(scans))
    monkeypatch.setenv("SILENTBLUE_STATE_DIR", str(tmp_path / "state"))
    first = run_scan(repo=repo, state_dir=tmp_path / "state", output_dir=scans, cwd=tmp_path)
    report_path = Path(first.findings_path)
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    payload["findings"] = [
        item for item in payload["findings"] if item["rule_id"] != "request-reaches-code-execution"
    ]
    payload["findings"].append(
        {
            "case_id": "sb1_" + "a" * 32,
            "number": 1,
            "rule_id": "dynamic-eval",
            "control_family": "injection",
            "severity": "high",
            "title": "Dynamic code execution of external input",
            "file": "app.py",
            "line": 5,
            "description": "eval is invoked on a line that also references external input.",
            "remediation": "Remove eval.",
            "snippet": "    eval(request.data)",
            "confidence": 0.8,
            "origin": "detector",
            "verdict": "detector",
            "role": "product",
        }
    )
    report_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    result = run_refresh(repo=repo, state_dir=tmp_path / "state", output_dir=scans, cwd=tmp_path)
    assert result.actual_cost_usd == 0.0
    refreshed = json.loads(report_path.read_text(encoding="utf-8"))
    hits = [item for item in refreshed["findings"] if item["rule_id"] == "request-reaches-code-execution"]
    assert hits
    assert hits[0]["severity"] == "critical"
    assert hits[0]["cvss_score"] == 9.8
    assert "made no model calls" in refreshed["summary"]


def test_report_keeps_critical_score(tmp_path):
    _write(
        tmp_path,
        {
            "app.py": _FLASK
            + "@app.route('/run', methods=['POST'])\n"
            + "def run():\n"
            + "    eval(request.data)\n"
        },
    )
    findings = _detect(tmp_path)
    hit = _execution(findings)[0]
    assert hit.cvss_score == 9.8
    # Report rendering must keep the path score rather than the generic high vector.
    from silentblue.models import RunState
    from silentblue.scope import collect_scope as _scope

    scope = _scope(tmp_path, ScopeConfig())
    state = RunState(
        tool_version="0.9.8",
        ruleset_digest="test",
        run_id="t",
        repo=str(tmp_path),
        repo_name=tmp_path.name,
        started_at="2026-12-31T00:00:00Z",
        stop_after="d9",
        scope=scope,
        findings=findings,
    )
    report = build_report(state, {"d5": "completed", "d9": "completed"}, generated_at="2026-12-31T00:00:00Z")
    shown = [item for item in report.findings if item.rule_id == "request-reaches-code-execution"]
    assert shown[0].severity == "critical"
    assert shown[0].cvss_score == 9.8
    assert shown[0].number >= 1
