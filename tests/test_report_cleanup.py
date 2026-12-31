"""Placeholder secrets, report order, and a no-model refresh."""

from __future__ import annotations

import json
from pathlib import Path

from silentblue.assess import _observation_to_finding
from silentblue.detectors import detect
from silentblue.evidence import fixture_secret, placeholder_credential
from silentblue.models import Finding, Metrics, FinalReport, ScopedFile, ScopeResult, WorkUnit
from silentblue.rank import case_id_for, order_for_report
from silentblue.reading import render_html, render_markdown
from silentblue.refresh import run_refresh
from silentblue.roles import path_role
from silentblue.runner import run_scan


def _scope(path: str, size: int, language: str = "python") -> ScopeResult:
    return ScopeResult(files=[ScopedFile(path=path, size=size, language=language)])


def test_placeholder_integration_keys_are_not_secrets(tmp_path):
    docs = "\n".join(
        [
            'export NOVITA_API_KEY="your-novita-api-key"',
            'os.environ["XAI_API_KEY"] = "your-xai-api-key"',
            'api_key="bce-v3/ALTAK-XXXXXXXX/XXXXXXXXXXXXXXXX"',
            'api_key = "your-api-key"',
            'apiKey: "<your-api-key>",',
            '"SERVICE_API_KEY": "your-api-key",',
        ]
    )
    source = tmp_path / "app.py"
    source.write_text('password = "s3cret-value"\n', encoding="utf-8")
    guide = tmp_path / "guide.mdx"
    guide.write_text(docs, encoding="utf-8")
    scope = ScopeResult(
        files=[
            ScopedFile(path="app.py", size=source.stat().st_size, language="python"),
            ScopedFile(path="guide.mdx", size=guide.stat().st_size, language="unknown"),
        ]
    )
    findings, dropped = detect(tmp_path, scope)
    secret_files = [(item.file, item.line) for item in findings if item.rule_id == "hardcoded-secret"]
    assert secret_files == [("app.py", 1)]
    assert any(item.reason == "fixture" and item.file == "guide.mdx" and item.line == 1 for item in dropped)
    assert placeholder_credential('export NOVITA_API_KEY="your-novita-api-key"')
    assert placeholder_credential('apiKey: "<your-api-key>",')
    assert placeholder_credential('"SERVICE_API_KEY": "your-api-key",')
    assert placeholder_credential("api_key = your-api-key")
    assert placeholder_credential("export OPENAI_API_KEY=<your-api-key>")
    assert fixture_secret("your-novita-api-key")
    assert fixture_secret(" *** Hidden ***")
    assert placeholder_credential('api_key = " *** Hidden ***"')
    assert fixture_secret("AKIA12REDACTED34ABCD")
    assert placeholder_credential('api_key = "AKIA12REDACTED34ABCD"')
    assert fixture_secret("[Redacted]")
    assert fixture_secret("[Filtered]")
    assert placeholder_credential('api_key = "[Redacted]"')
    assert placeholder_credential('api_key = "[Filtered]"')
    assert path_role("docs/integrations/example-ai.mdx") == "docs"


def test_model_placeholder_secret_is_dropped(tmp_path):
    path = tmp_path / "novita-ai.mdx"
    path.write_text('export NOVITA_API_KEY="your-novita-api-key"\n', encoding="utf-8")
    unit = WorkUnit(unit_id="u1", control_family="secrets", title="secrets", paths=["novita-ai.mdx"])
    finding = _observation_to_finding(
        tmp_path,
        unit,
        {
            "file": "novita-ai.mdx",
            "line": 1,
            "category": "secrets",
            "title": "Hardcoded secret on API key for integration Novita",
            "impact": "A key is written in the guide.",
            "recommendation": "Load the key from the environment.",
            "severity": "high",
            "confidence": 0.8,
        },
    )
    assert finding is None


def test_model_redacted_standin_is_dropped_and_real_secret_stays(tmp_path):
    path = tmp_path / "app.py"
    path.write_text('api_key = "[Redacted]"\napi_key = "s3cret-value-here"\n', encoding="utf-8")
    unit = WorkUnit(unit_id="u1", control_family="secrets", title="secrets", paths=["app.py"])
    dropped = _observation_to_finding(
        tmp_path,
        unit,
        {
            "file": "app.py",
            "line": 1,
            "category": "secrets",
            "title": "Hardcoded API key",
            "impact": "A key is written in source.",
            "recommendation": "Load the key from the environment.",
            "severity": "high",
            "confidence": 0.8,
        },
    )
    kept = _observation_to_finding(
        tmp_path,
        unit,
        {
            "file": "app.py",
            "line": 2,
            "category": "secrets",
            "title": "Hardcoded API key",
            "impact": "A key is written in source.",
            "recommendation": "Load the key from the environment.",
            "severity": "high",
            "confidence": 0.8,
        },
    )
    assert dropped is None
    assert kept is not None
    assert kept.line == 2
    assert "s3cret-value-here" not in kept.snippet
    assert "[hidden by report]" in kept.snippet


def test_model_webhook_url_secret_reference_is_dropped(tmp_path):
    path = tmp_path / "ci.yml"
    path.write_text(
        "webhook_url: secrets.action_monitoring_slack\n"
        "webhook-url: ${{ secrets.action_monitoring_slack }}\n"
        "webhook_url: https://hooks.example.invalid/services/T000/B000/livevalue\n",
        encoding="utf-8",
    )
    unit = WorkUnit(unit_id="u1", control_family="secrets", title="secrets", paths=["ci.yml"])

    def observe(line: int):
        return _observation_to_finding(
            tmp_path,
            unit,
            {
                "file": "ci.yml",
                "line": line,
                "category": "secrets",
                "title": "Webhook URL",
                "impact": "A webhook URL is written in the workflow.",
                "recommendation": "Load the webhook from the secret store.",
                "severity": "high",
                "confidence": 0.8,
            },
        )

    assert observe(1) is None
    assert observe(2) is None
    kept = observe(3)
    assert kept is not None
    assert kept.line == 3
    assert placeholder_credential("webhook_url: secrets.action_monitoring_slack")
    assert placeholder_credential("webhook-url: ${{ secrets.action_monitoring_slack }}")
    assert not placeholder_credential(
        "webhook_url: https://hooks.example.invalid/services/T000/B000/livevalue"
    )


def test_product_findings_start_at_one_and_group_by_severity():
    docs = Finding(
        case_id=case_id_for("guide.md", 1, "hardcoded-secret"),
        rule_id="hardcoded-secret",
        control_family="secrets",
        severity="high",
        title="Hardcoded secret",
        file="guide.md",
        line=1,
        description="A docs row.",
        remediation="Remove it.",
        snippet="api_key = 's3cret-value'",
        confidence=0.9,
        role="docs",
    )
    low = Finding(
        case_id=case_id_for("app.py", 4, "debug-enabled"),
        rule_id="debug-enabled",
        control_family="configuration",
        severity="low",
        title="Debug is enabled",
        file="app.py",
        line=4,
        description="Debug stays on.",
        remediation="Turn debug off.",
        snippet="DEBUG = True",
        confidence=0.7,
        role="product",
    )
    high = Finding(
        case_id=case_id_for("app.py", 2, "sql-unparameterized"),
        rule_id="sql-unparameterized",
        control_family="injection",
        severity="high",
        title="SQL built by string assembly",
        file="app.py",
        line=2,
        description="The query is assembled.",
        remediation="Use a bound parameter.",
        snippet='conn.execute("SELECT " + name)',
        confidence=0.8,
        role="product",
    )
    ordered = order_for_report([docs, low, high])
    assert [item.number for item in ordered] == [1, 2, 3]
    assert [item.severity for item in ordered[:2]] == ["high", "low"]
    assert ordered[0].file == "app.py"
    report = FinalReport(
        version="0.9.8",
        repo_name="sample",
        profile="detect",
        stop_after="d9",
        generated_at="2026-12-01T00:00:00Z",
        summary="Two gaps.",
        stages={"d9": "completed"},
        metrics=Metrics(
            files=2,
            bytes=8,
            languages={"python": 1},
            primary_language="python",
            manifests=[],
            control_hints=[],
            findings=3,
            dropped=0,
        ),
        findings=ordered,
        dropped=[],
    )
    markdown = render_markdown(report)
    findings = markdown.split("## Findings", 1)[1].split("## Appendix", 1)[0]
    assert "sam-1" in findings
    assert findings.index("sam-1") < findings.index("sam-2")
    assert "High" in markdown.split("## Summary", 1)[1].split("## Categories", 1)[0]
    summary = markdown.split("## Summary", 1)[1].split("## Categories", 1)[0]
    assert "| High | 1 |" in summary or "High" in summary
    html = render_html(report)
    assert "table.index th:nth-child(3)" in html
    assert "width: 3.4rem" in html


def test_refresh_drops_placeholder_findings_without_model_calls(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "def lookup(conn, name):\n    conn.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n",
        encoding="utf-8",
    )
    (repo / "novita-ai.mdx").write_text('export NOVITA_API_KEY="your-novita-api-key"\n', encoding="utf-8")
    scans = tmp_path / "scans"
    monkeypatch.setenv("SILENTBLUE_OUTPUT_DIR", str(scans))
    monkeypatch.setenv("SILENTBLUE_STATE_DIR", str(tmp_path / "state"))
    first = run_scan(repo=repo, state_dir=tmp_path / "state", output_dir=scans, cwd=tmp_path)
    assert first.findings_path
    report_path = Path(first.findings_path)
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    payload["version"] = "0.9.7"
    payload["findings"].append(
        {
            "case_id": case_id_for("novita-ai.mdx", 1, "assessment-secrets"),
            "number": 11,
            "rule_id": "assessment-secrets",
            "control_family": "secrets",
            "severity": "high",
            "title": "Hardcoded secret on API key for integration Novita",
            "file": "novita-ai.mdx",
            "line": 1,
            "description": "A key is written in the guide.",
            "remediation": "Load the key from the environment.",
            "snippet": 'export NOVITA_API_KEY="your-novita-api-key"',
            "confidence": 0.8,
            "origin": "assessment",
            "category": "secrets",
            "verdict": "confirmed",
            "role": "product",
        }
    )
    report_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    result = run_refresh(repo=repo, state_dir=tmp_path / "state", output_dir=scans, cwd=tmp_path)
    assert result.actual_cost_usd == 0.0
    assert "no model calls" in result.message
    refreshed = json.loads(report_path.read_text(encoding="utf-8"))
    titles = [item["title"] for item in refreshed["findings"]]
    assert "Hardcoded secret on API key for integration Novita" not in titles
    product = [item for item in refreshed["findings"] if item.get("role") in {"", "product"}]
    assert product
    assert product[0]["number"] == 1
    assert refreshed["version"] == "0.9.8"
    assert "made no model calls" in refreshed["summary"]


def test_refresh_drops_redacted_standins_and_keeps_real_secrets(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        'api_key = "[Redacted]"\napi_key = "s3cret-value-here"\npassword = "admin"\n',
        encoding="utf-8",
    )
    scans = tmp_path / "scans"
    monkeypatch.setenv("SILENTBLUE_OUTPUT_DIR", str(scans))
    monkeypatch.setenv("SILENTBLUE_STATE_DIR", str(tmp_path / "state"))
    first = run_scan(repo=repo, state_dir=tmp_path / "state", output_dir=scans, cwd=tmp_path)
    report_path = Path(first.findings_path)
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    payload["findings"].append(
        {
            "case_id": case_id_for("app.py", 1, "assessment-secrets"),
            "number": 11,
            "rule_id": "assessment-secrets",
            "control_family": "secrets",
            "severity": "high",
            "title": "Hardcoded secret",
            "file": "app.py",
            "line": 1,
            "description": "A key is written in source.",
            "remediation": "Load the key from the environment.",
            "snippet": 'api_key = "[Redacted]"',
            "confidence": 0.8,
            "origin": "assessment",
            "category": "secrets",
            "verdict": "confirmed",
            "role": "product",
        }
    )
    report_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    run_refresh(repo=repo, state_dir=tmp_path / "state", output_dir=scans, cwd=tmp_path)
    refreshed = json.loads(report_path.read_text(encoding="utf-8"))
    rules = {(item["rule_id"], item["line"], item.get("origin")) for item in refreshed["findings"]}
    assert ("hardcoded-secret", 1, "detector") not in rules
    assert ("assessment-secrets", 1, "assessment") not in rules
    secret = next(item for item in refreshed["findings"] if item["rule_id"] == "hardcoded-secret")
    assert secret["line"] == 2
    assert "[Redacted]" not in secret["snippet"]
    assert "[REDACTED]" not in secret["snippet"]
    assert "[hidden by report]" in secret["snippet"]
    assert any(item["rule_id"] == "default-credential" and item["line"] == 3 for item in refreshed["findings"])


def test_refresh_drops_webhook_url_secret_references(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ci.yml").write_text(
        "webhook-url: ${{ secrets.action_monitoring_slack }}\n"
        + "\n" * 10
        + "webhook_url: https://hooks.example.invalid/services/T000/B000/livevalue\n"
        + 'api_key = "s3cret-value-here"\n',
        encoding="utf-8",
    )
    scans = tmp_path / "scans"
    monkeypatch.setenv("SILENTBLUE_OUTPUT_DIR", str(scans))
    monkeypatch.setenv("SILENTBLUE_STATE_DIR", str(tmp_path / "state"))
    first = run_scan(repo=repo, state_dir=tmp_path / "state", output_dir=scans, cwd=tmp_path)
    report_path = Path(first.findings_path)
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    payload["findings"].extend(
        [
            {
                "case_id": case_id_for("ci.yml", 1, "assessment-secrets"),
                "number": 11,
                "rule_id": "assessment-secrets",
                "control_family": "secrets",
                "severity": "high",
                "title": "Webhook URL",
                "file": "ci.yml",
                "line": 1,
                "description": "A webhook URL is written in the workflow.",
                "remediation": "Load the webhook from the secret store.",
                "snippet": "webhook-url: ${{ secrets.action_monitoring_slack }}",
                "confidence": 0.8,
                "origin": "assessment",
                "category": "secrets",
                "verdict": "confirmed",
                "role": "product",
            },
            {
                "case_id": case_id_for("ci.yml", 12, "assessment-secrets"),
                "number": 12,
                "rule_id": "assessment-secrets",
                "control_family": "secrets",
                "severity": "high",
                "title": "Webhook URL",
                "file": "ci.yml",
                "line": 12,
                "description": "A webhook URL is written in the workflow.",
                "remediation": "Load the webhook from the secret store.",
                "snippet": "webhook_url: https://hooks.example.invalid/services/T000/B000/livevalue",
                "confidence": 0.8,
                "origin": "assessment",
                "category": "secrets",
                "verdict": "confirmed",
                "role": "product",
            },
        ]
    )
    report_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    run_refresh(repo=repo, state_dir=tmp_path / "state", output_dir=scans, cwd=tmp_path)
    refreshed = json.loads(report_path.read_text(encoding="utf-8"))
    titles_and_lines = {(item["title"], item["line"]) for item in refreshed["findings"]}
    assert ("Webhook URL", 1) not in titles_and_lines
    assert ("Webhook URL", 12) in titles_and_lines
    assert any(item["rule_id"] == "hardcoded-secret" and item["line"] == 13 for item in refreshed["findings"])
