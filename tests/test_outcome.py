"""The outcome block: what happened, why, and the one next step. No network calls."""

from __future__ import annotations

import io
import json
import socket
import urllib.error

import pytest

from silentblue.dialogue import interpret
from silentblue.errors import RunError
from silentblue.model import HttpModelClient, failure_label
from silentblue.models import Finding, ModelConfig, VerificationRecord
from silentblue.outcome import verify_outcome
from silentblue.runner import run_scan
from silentblue.session import _progress_line, run_session


def _settings() -> ModelConfig:
    return ModelConfig(provider="openai", api_key="sk-test", timeout_s=7)


@pytest.mark.parametrize(
    ("raised", "label"),
    [
        (urllib.error.URLError(socket.timeout("timed out")), "timeout"),
        (TimeoutError("timed out"), "timeout"),
        (urllib.error.HTTPError("https://x", 429, "Too Many", {}, io.BytesIO(b"")), "rate limited"),
        (urllib.error.HTTPError("https://x", 503, "Unavailable", {}, io.BytesIO(b"")), "server error"),
        (urllib.error.HTTPError("https://x", 400, "Bad", {}, io.BytesIO(b"")), "endpoint error"),
        (urllib.error.URLError(ConnectionRefusedError("refused")), "unreachable"),
    ],
)
def test_http_failures_get_a_specific_label(monkeypatch, raised, label):
    def boom(*_args, **_kwargs):
        raise raised

    monkeypatch.setattr("urllib.request.urlopen", boom)
    with pytest.raises(RunError) as caught:
        HttpModelClient(_settings()).complete("s", "u")
    assert failure_label(caught.value) == label


def test_timeout_message_names_the_limit(monkeypatch):
    def boom(*_args, **_kwargs):
        raise TimeoutError("timed out")

    monkeypatch.setattr("urllib.request.urlopen", boom)
    with pytest.raises(RunError, match="timed out after 7s"):
        HttpModelClient(_settings()).complete("s", "u")


class _TimesOut:
    def complete(self, system: str, user: str) -> str:
        raise RunError("model endpoint timed out after 60s")


class _Scripted:
    def __init__(self, replies: list[str]) -> None:
        self.replies = list(replies)

    def complete(self, system: str, user: str) -> str:
        if not self.replies:
            raise RunError("model reply was empty")
        return self.replies.pop(0)


def _assess(workspace, client, *, resume: bool = False):
    return run_scan(
        repo=workspace["repo"],
        state_dir=workspace["state"],
        manifest_dir=workspace["manifests"],
        profile="assess",
        client=client,
        resume=resume,
    )


def _report(workspace) -> dict:
    return json.loads((workspace["out"] / "security-scan" / "findings.json").read_text(encoding="utf-8"))


def test_timeouts_explain_the_cause_and_the_next_step(workspace):
    (workspace["repo"] / "app.py").write_text("value = 1\n", encoding="utf-8")
    result = _assess(workspace, _TimesOut())
    assert result.exit_code == 1
    assert "failed: timeout" in result.message
    text = "\n".join(result.outcome)
    assert "Model review   partial: 0 of 1 listed files read (0%)" in text
    assert "call failed       1 units (timeout 1)" in text
    assert "Release gate   failed: model review incomplete" in text
    assert "Most failed calls timed out." in text
    assert "/budget workers 2, then /scan resume (retries 1 units)." in text
    cli = "\n".join(result.outcome_cli)
    assert "Set SILENTBLUE_WORKERS=2" in cli
    assert "--profile assess --resume" in cli


def test_resume_retries_units_whose_calls_failed(workspace):
    (workspace["repo"] / "app.py").write_text("value = 1\n", encoding="utf-8")
    first = _assess(workspace, _TimesOut())
    assert _report(workspace)["metrics"]["model_review"] == "incomplete"
    assert first.exit_code == 1
    empty = json.dumps({"observations": []})
    second = _assess(workspace, _Scripted([empty, empty, empty, empty]), resume=True)
    report = _report(workspace)
    assert report["metrics"]["model_review"] == "complete"
    assert second.exit_code == 0
    text = "\n".join(second.outcome)
    assert "Model review   complete: 1 of 1 listed files read (100%)" in text
    assert "Release gate   passed" in text
    assert "Nothing is blocking the release gate." in text


def test_resume_reopens_an_older_checkpoint_marked_finished(workspace):
    (workspace["repo"] / "app.py").write_text("value = 1\n", encoding="utf-8")
    _assess(workspace, _TimesOut())
    checkpoint = next(workspace["state"].rglob("checkpoints/d4.json"))
    saved = json.loads(checkpoint.read_text(encoding="utf-8"))
    saved["complete"] = True
    checkpoint.write_text(json.dumps(saved), encoding="utf-8")
    empty = json.dumps({"observations": []})
    result = _assess(workspace, _Scripted([empty, empty, empty, empty]), resume=True)
    assert _report(workspace)["metrics"]["model_review"] == "complete"
    assert result.exit_code == 0


def test_unusable_replies_are_named_and_resume_is_the_next_step(workspace):
    (workspace["repo"] / "app.py").write_text("value = 1\n", encoding="utf-8")
    result = _assess(workspace, _Scripted(["not json", "not json"]))
    text = "\n".join(result.outcome)
    assert "reply unusable    1 units" in text
    assert "not the JSON the review needs" in text
    assert "/scan resume retries 1 units" in text


def test_detect_outcome_has_no_model_section(workspace):
    (workspace["repo"] / "app.py").write_text("value = 1\n", encoding="utf-8")
    result = run_scan(repo=workspace["repo"], state_dir=workspace["state"], manifest_dir=workspace["manifests"])
    text = "\n".join(result.outcome)
    assert "Model review" not in text
    assert "Findings       0 product gaps" in text
    assert "Release gate   passed" in text


def test_report_summary_names_why_files_were_not_read(workspace):
    (workspace["repo"] / "app.py").write_text("value = 1\n", encoding="utf-8")
    _assess(workspace, _TimesOut())
    summary = _report(workspace)["summary"]
    assert "Unread review units by cause: call failed (timeout) 1." in summary
    assert "Resume with /scan resume." in summary


def _session(workspace, lines: list[str]) -> str:
    (workspace["repo"] / "app.py").write_text(
        'def lookup(conn, name):\n    conn.execute("SELECT " + name)\n', encoding="utf-8"
    )
    pending = iter(lines)
    output: list[str] = []
    run_session(
        workspace["repo"],
        state_dir=workspace["state"],
        manifest_dir=workspace["manifests"],
        reader=lambda: next(pending),
        writer=output.append,
    )
    return "\n".join(output)


def test_session_prints_the_outcome_and_status_repeats_the_next_step(workspace):
    text = _session(workspace, ["/status", "/quit"])
    assert "Outcome" in text
    assert "Release gate   failed: 1 product gap open" in text
    assert "release gate  failed: 1 product gap open" in text
    assert "next  /findings lists them; /report opens the full report." in text
    assert "findings  1 (1 product gap)" in text


def test_stop_with_nothing_running_says_so(workspace):
    text = _session(workspace, ["/stop", "/quit"])
    assert "Nothing is running." in text


def test_help_results_explains_each_outcome_line(workspace):
    text = _session(workspace, ["/help results", "what happened", "/quit"])
    assert "The Outcome block, line by line" in text
    assert text.count("model, unchecked Leads from the model review") == 2
    assert interpret("/help results").command == "/help results"
    assert interpret("stop scan").command == "/stop"


def test_live_line_shows_failed_calls():
    line = _progress_line("Model review", {"model_calls": 40, "failed_calls": 12, "last_failure": "timeout"})
    assert "calls 40" in line
    assert "failed 12 (last: timeout)" in line


def _finding(line: int, *, origin: str = "detector", verification: VerificationRecord | None = None) -> Finding:
    return Finding(
        rule_id="sql-unparameterized" if origin == "detector" else "assessment-injection",
        control_family="injection",
        severity="high",
        title="SQL",
        file="app.py",
        line=line,
        description="d",
        remediation="r",
        confidence=0.8,
        origin=origin,  # type: ignore[arg-type]
        verdict="detector" if origin == "detector" else "pending",
        verification=verification,
    )


def test_verify_outcome_counts_dismissed_kept_and_unchecked():
    before = [_finding(1), _finding(2), _finding(3, origin="assessment")]
    after = [
        _finding(1, verification=VerificationRecord(verdict="false_positive_pattern")),
        _finding(2, verification=VerificationRecord(verdict="confirmed_actionable")),
        _finding(3, origin="assessment"),
    ]
    lines = verify_outcome(
        before,
        after,
        status="partial",
        dismissed=1,
        call_failures=["rate limited", "rate limited"],
        budget_exhausted=False,
        owner_stopped=False,
        workers=16,
        max_calls=400,
    )
    text = "\n".join(lines)
    assert "Verify         partial: product gaps 3 before, 2 after" in text
    assert "dismissed         1" in text
    assert "still open        1 checked and kept" in text
    assert "not checked       1" in text
    assert "calls failed      2 (rate limited 2)" in text
    assert "Release gate   failed: verification partial; 2 product gaps open" in text
    assert "/budget workers 8, then /verify (checks the 1 left)." in text
