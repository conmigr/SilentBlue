"""Report layout and the reach checks that decide what a finding may recommend."""

from __future__ import annotations

from pathlib import Path

import yaml

from silentblue.models import (
    ComponentDetail,
    CoverageLedger,
    FinalReport,
    Finding,
    Metrics,
    VerificationRecord,
    VerificationRef,
)
from silentblue.reach import NO_SAFE_PATCH, apply_reach
from silentblue.reading import render_html, render_markdown, render_pdf
from silentblue.titles import specific_title

_LAYOUT = Path(__file__).resolve().parents[1] / "src" / "silentblue" / "profiles" / "report.yaml"


def _finding(**kwargs) -> Finding:
    base = dict(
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
    )
    base.update(kwargs)
    return Finding(**base)


def test_report_yaml_names_the_reading_fields():
    document = yaml.safe_load(_LAYOUT.read_text(encoding="utf-8"))
    fields = document["finding"]["fields"]
    assert fields[:5] == ["Title", "Severity", "Reference", "Case", "Verdict"]
    assert "CVSS" in fields
    assert document["index"]["finding_id_nowrap"] is True
    assert document["review"]["unread_on_own_line"] is True
    assert document["opening"]["omit"] == ["assessment_date", "version"]
    assert document["finding"]["bar"] == "#4f7db0"


def test_unread_paths_start_on_their_own_line():
    report = FinalReport(
        version="0.9.6",
        repo_name="sample",
        profile="assess",
        stop_after="d9",
        generated_at="2026-12-01T00:00:00Z",
        summary="Partial.",
        stages={"d9": "completed"},
        metrics=Metrics(
            files=1,
            bytes=8,
            languages={"python": 1},
            primary_language="python",
            manifests=[],
            control_hints=[],
            findings=0,
            dropped=0,
            model_review="incomplete",
        ),
        coverage=CoverageLedger(unread=["app.py", "auth.py"]),
        findings=[],
        dropped=[],
    )
    markdown = render_markdown(report)
    assert "\n\nUnread paths: app.py, auth.py.\n" in markdown
    opening = markdown.split("## Summary", 1)[0]
    assert "was recorded on" not in opening
    assert "with version" not in opening
    html = render_html(report)
    assert "border-left: 4px solid #4f7db0" in html
    assert "#a16207" not in html
    assert "white-space: nowrap" in html


def test_a_generic_title_becomes_the_defect():
    title = specific_title(
        "Control gap",
        rule_id="assessment-authentication",
        file="auth.py",
        description="Token introduces a timing side channel. The compare is not constant time.",
    )
    assert title == "Token introduces a timing side channel"
    listed = specific_title(
        "aiohttp 3.13.2 is named by GHSA-1, GHSA-2, GHSA-3, GHSA-4",
        rule_id="dependency-vulnerable",
        file="requirements.txt",
        description="The advisories are GHSA-1, GHSA-2.",
    )
    assert listed == "Dependency vulnerable in requirements.txt"


def test_an_unimported_pin_is_dropped(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    finding = _finding(
        rule_id="dependency-vulnerable",
        control_family="supply-chain",
        severity="medium",
        title="Dependency vulnerable in requirements.txt",
        file="requirements.txt",
        line=1,
        description="The advisories are GHSA-1.",
        remediation="Move requests to 2.32.4.",
        snippet="requests==2.32.3",
        component=ComponentDetail(
            ecosystem="PyPI",
            name="requests",
            version="2.32.3",
            purl="pkg:pypi/requests@2.32.3",
        ),
    )
    kept, dropped = apply_reach(tmp_path, [finding], ["app.py"])
    assert kept == []
    assert dropped[0].reason == "already_clear"


def test_a_model_row_without_an_entry_point_is_latent(tmp_path):
    (tmp_path / "auth.py").write_text(
        "def check(token, expected):\n    return token == expected\n",
        encoding="utf-8",
    )
    finding = _finding(
        rule_id="assessment-authentication",
        control_family="authentication",
        title="Token introduces a timing side channel",
        file="auth.py",
        line=2,
        description="The compare is not constant time.",
        remediation="hmac.compare_digest(token, expected)",
        snippet="return token == expected",
        origin="assessment",
        verdict="confirmed",
        playbook="authentication",
    )
    kept, _dropped = apply_reach(tmp_path, [finding], ["auth.py"])
    assert kept[0].verdict == "latent"
    assert "Latent:" in kept[0].description


def test_a_patch_that_needs_a_new_variable_is_not_shown(tmp_path):
    (tmp_path / "app.py").write_text(
        "def view(request, conn):\n    conn.execute(\"SELECT \" + request.args.get('name'))\n",
        encoding="utf-8",
    )
    finding = _finding(
        line=2,
        description="The query uses the request.",
        remediation='path = os.environ["ENV_FILE_PATH"]\nload_dotenv(path)\n',
        origin="assessment",
        verdict="confirmed",
    )
    kept, _dropped = apply_reach(tmp_path, [finding], ["app.py"])
    assert kept[0].verdict == "confirmed"
    assert kept[0].remediation == NO_SAFE_PATCH


def test_a_localhost_default_is_not_rewritten(tmp_path):
    (tmp_path / "app.py").write_text(
        "def view(request):\n"
        "    return connect('postgres://localhost/app', request.args.get('q'))\n",
        encoding="utf-8",
    )
    finding = _finding(
        rule_id="assessment-tls",
        title="Database URL skips certificate checks",
        line=2,
        description="The URL is local.",
        remediation='connect(url, sslmode="require")',
        snippet="postgres://localhost/app",
        origin="assessment",
        verdict="confirmed",
    )
    kept, _dropped = apply_reach(tmp_path, [finding], ["app.py"])
    assert kept[0].remediation == NO_SAFE_PATCH


def test_remediation_code_uses_the_evidence_color():
    report = FinalReport(
        version="0.9.6",
        repo_name="sample",
        profile="detect",
        stop_after="d9",
        generated_at="2026-12-01T00:00:00Z",
        summary="One gap.",
        stages={"d9": "completed"},
        metrics=Metrics(
            files=1,
            bytes=8,
            languages={"python": 1},
            primary_language="python",
            manifests=[],
            control_hints=[],
            findings=1,
            dropped=0,
        ),
        findings=[
            _finding(
                case_id="sb1_" + "ab" * 16,
                description="The query is assembled. The entry point is view.",
                remediation='Use a bound parameter.\nconn.execute("SELECT ?", (name,))\n',
            )
        ],
        dropped=[],
    )
    html = render_html(report)
    assert "class='label'>Title:</span>" in html
    assert "class='value'>none</span>" in html
    assert "SELECT ?" in html
    assert "<pre><code>" in html
    assert html.index("class='label'>Remediation:</span>") < html.index("SELECT ?")
    assert "#e8f0f7" in html
    assert "id='sam-1'" in html
    assert "<a href='#sam-1'>sam-1</a>" in html


def test_verification_and_fields_render_cleanly():
    report = FinalReport(
        version="0.9.6",
        repo_name="sample",
        profile="assess",
        stop_after="d9",
        generated_at="2026-12-01T00:00:00Z",
        summary="One gap.",
        stages={"d9": "completed"},
        metrics=Metrics(
            files=1,
            bytes=8,
            languages={"python": 1},
            primary_language="python",
            manifests=[],
            control_hints=[],
            findings=1,
            dropped=0,
        ),
        findings=[
            _finding(
                case_id="sb1_" + "cd" * 16,
                number=1,
                description="The query is assembled from request input without binding.",
                verification=VerificationRecord(
                    verdict="confirmed_actionable",
                    priority="P1",
                    rationale="Caller input reaches the sink without parameterization.",
                    evidence_refs=[VerificationRef(file="app.py", line=2, note="execute")],
                ),
            )
        ],
        dropped=[],
    )
    html = render_html(report)
    assert "class='panel'" in html
    assert "class='label'>Verdict:</span>" in html
    assert "confirmed_actionable" in html
    assert "class='label'>Rationale:</span>" in html
    assert "class='label'>Priority:</span>" in html
    assert "class='field inline'" in html
    assert "class='field stack'" in html
    markdown = render_markdown(report)
    assert "**Verification**" in markdown
    assert "- **Verdict:** confirmed_actionable" in markdown
    assert "- **Priority:** P1" in markdown
    pdf = render_pdf(report)
    assert pdf.startswith(b"%PDF")
