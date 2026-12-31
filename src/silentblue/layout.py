"""Terminal layout for the session and the one-shot commands.

A pipe keeps one record per line. A terminal gets a title, aligned content,
and a working, done, or waiting line so a turn is visible.
"""

from __future__ import annotations

import os
import re
import shutil
import sys

from silentblue.models import Finding
from silentblue.reading import display_id, matter
_ROW = re.compile(r"^([A-Za-z][A-Za-z0-9 _./-]{0,40}): (.+)$")
_SEVERITY = {
    "critical": "\033[38;2;127;29;29m",
    "high": "\033[38;2;154;52;18m",
    "medium": "\033[38;2;161;98;7m",
    "low": "\033[38;2;87;83;78m",
    "info": "\033[38;2;87;83;78m",
}
_RESET = "\033[0m"
_BLUE = "\033[38;2;79;125;176m"

HELP_SHORT = """\
/status     Where this session is
/findings   The gaps, or /finding sam-1 for one
/scan       Detect. /scan osv and /scan assess ask first
/refresh    Rewrite the report with the current checks. No model calls
/budget     Recommended ceilings; /budget apply this session
/model      Draft or accept the threat model
/report     The HTML, PDF, and JSON that were written
/stop       Stop a running scan or verify; finished work is kept
/quit       Leave

After a scan or verify, the Outcome block says what happened and the next
step. /help results explains each line. Ask how budget, scan, or the model
works — or /help budget, /help scan, /help model, /help verify,
/help findings. A sentence works in place of a command.
"""


def session_start_guide(*, reused_report: bool, finding_count: int = 0) -> str:
    """Short opening walkthrough so the operator knows the next few moves."""

    if reused_report:
        head = (
            f"Loaded the last report ({finding_count} findings). "
            "No opening detect — use /scan fresh only when the code changed."
        )
        next_step = (
            "Next: if offered a budget, answer yes; then /verify (cheap on a large report) "
            "or /scan assess osv (full model + advisories)."
        )
    else:
        head = "Opening detect finished. Findings are ready for review or a deeper pass."
        next_step = (
            "Next: if offered a budget, answer yes; then /scan assess osv "
            "or /verify if you only want a second look at findings."
        )
    return "\n".join(
        [
            head,
            "",
            "How to run this session",
            "  1. Budget   — yes to apply ceilings for this session; /budget save to persist",
            "  2. Deepen   — /scan assess osv   or   /verify",
            "  3. Read     — /findings   /finding 1   /report",
            "  4. Model    — /model draft   then   /model accept",
            "  5. Rescan   — /scan or /scan fresh only when the tree changed",
            "",
            next_step,
            "Ask how budget or the model works. /help for the command list.",
        ]
    )


HELP_SCAN = """\
Scan

Commands
  /scan                 Detect only (offline rules, no model calls)
  /scan fresh           Detect from scratch; ignore prior detect cache
  /scan osv             Detect, then query OSV advisories. Asks first
  /scan assess          Model review of open cases. Prints estimate; asks first
  /scan assess fresh    Assess from scratch. Asks first
  /scan assess osv      Assess, then OSV. Asks first
  /scan resume          Continue assess: read units not started yet, and retry
                        units whose call failed or whose reply was unusable
  /scan resume N        Continue with up to N more calls
  /stop                 Stop the running scan after calls in flight; resume later
  /verify               Second-layer check of findings (uses model). Asks first
  /verify N             Verify with up to N calls
  /refresh              Reapply the current checks to this report. No model calls
  /clean                Clear prior reports, cases, and checkpoints
  /deploy               Review deployment files. Asks first

How scan and rescan work
  Detect walks the tree with local detectors. It does not call the LLM.
  Opening run reuses findings.json when present so you are not stuck in a
  long detect before you can act. That is not a full rescan.
  /scan runs detect again and can keep prior advisories when possible.
  /scan fresh throws away detect checkpoints and rebuilds from the tree.
  /refresh rewrites the current report with this version's checks and layout.
  It keeps model findings whose lines are still in the tree, drops stand-in
  credentials, and makes no model calls. Use it after an upgrade when the
  code did not change. A new assess on a new version does not carry the old
  model findings, so that path is a full-cost review.
  Use a rescan when the code changed. If you only need deeper review of an
  existing report, prefer /verify or /scan assess osv — not another detect.
  Assess batches review units to the configured model until max_calls is hit.
  Verify spends the same call budget on findings already in the report.

What assess adds
  Each file the model reads can add findings marked "model, unchecked".
  They are leads, not confirmed gaps, and they count toward the release gate
  until /verify checks them. A larger budget reads more files, so it can
  add thousands of these on a big repository. /help results explains the
  Outcome block printed at the end.
"""

HELP_BUDGET = """\
Budget

Commands
  /budget               Show recommended workers and max_calls for this report
  /budget apply         Apply those ceilings for this session (no restart)
  /budget save          Write current ceilings to ~/.silentblue/.env
  /budget max_calls N   Override SILENTBLUE_MAX_CALLS for this session
  /budget workers N     Override SILENTBLUE_WORKERS for this session
  /cost                 Tokens and calls spent since this session started

How budget works
  SILENTBLUE_MAX_CALLS caps model round-trips for assess and for verify.
  The default (often 40) is a safety ceiling, not a promise to cover every
  finding. Large reports need a higher ceiling or verify will stop early.
  max_calls has no upper limit. It applies to each run and each resume.
  When calls run out, progress is saved and the outcome says where the run
  stopped and how many more calls it needs. Answer yes to continue with
  that many, type another number, or answer no and /scan resume later.
  SILENTBLUE_MAX_COST_USD optionally caps spending in dollars.
  SILENTBLUE_WORKERS is how many review units run in parallel.
  Before each assess, resume, or verify, Silent Blue measures that run: the
  review list, long files, entry points, the miss pass, and the findings
  verify will check. New model findings and retries are assumed, using what
  earlier runs here showed. If the budget is too small you are asked to
  approve new max_calls and workers. yes applies them; no keeps the current
  budget. /budget save persists them for next run.
  Editing .env alone does not change an already-open session — apply here,
  or quit and start run again after save.

Workers and provider limits
  More workers means more calls at the same moment. Providers cap that.
  Past the cap, calls time out or are rate limited; the live line shows
  "failed N (last: timeout)". If that count climbs, /stop, then
  /budget workers 8 (or lower), then /scan resume. Failed units are retried.
"""

HELP_RESULTS = """\
Results

The Outcome block, line by line
  Model review   Files the model read out of the files on its list.
                 "partial" means some were not read; the gate stays failed.
    read             Units (a few files each) the model read and answered.
    reply unusable   The model answered, but not in the JSON the review
                     needs, even after one retry.
    call failed      No answer. The cause is named: timeout, rate limited,
                     server error, unreachable, credential.
    not started      The call budget or /stop ended the run first.
  Findings       Product gaps: open rows in product code.
    detectors        Rule matches. Deterministic; the same code gives the
                     same rows.
    model, unchecked Leads from the model review. Not yet verified.
                     /verify checks them against the code.
    other open rows  Tests, docs, samples, hygiene. Kept on the record, not
                     in the release gate.
  Release gate   Passes when the model review is complete (assess only) and
                 no product gap is open. A failed gate exits 1.
  Why            The main reason the run stopped short, when it did.
  Next step      The one command that moves this run forward.

/status repeats the release gate and next step at any time.
"""

HELP_VERIFY = """\
Verify

Commands
  /verify               Second-layer verification of findings. Asks first

How verify works
  Verify does not re-walk the whole tree like detect. It takes findings
  already in the report, builds an evidence packet per cluster or finding,
  and asks the model to confirm, downgrade, or mark needs_verification.
  It shares SILENTBLUE_MAX_CALLS with assess. /verify counts the findings
  left to check and offers a budget that covers them.
  While it runs, the terminal live line shows cluster/finding progress and
  model calls. Type /status for the same counters if the prompt is free.
  Prefer /verify after a solid detect when you want a skeptical second pass
  without paying for a full assess read of the tree.
"""

HELP_FINDINGS = """\
Findings

Commands
  /findings             Gaps from the latest report
  /findings osv         Only the OSV rows
  /findings counts      Count by control category and severity
  /findings categories  Gaps grouped by control category
  /finding <number>     One gap. A case id or sam-1 also works
  /report               Paths of the written reports
  /exclusions           Directories left out of the scan
  /skills               Harness skills. /skill <name> shows one
  /prompts              Prompt templates. /prompt <name> shows one
  /triage               Decisions already recorded. A scan does not ask
  /triage assign <case id> <owner>
                      Name an owner. Asks first
  /triage accept <case id> <date> <reason>
                      Keep a risk until a date. Asks first
  /triage confirm <case id> <reason>
                      A test secret cannot authenticate. Asks first
"""

HELP_MODEL = """\
Model

Threat-model commands
  /model                Show the threat model
  /model draft          Draft from the current findings (no extra source read)
  /model draft assess   Draft after the model reads source. Asks first
  /model assume <text>  Add an assumption. Asks first
  /model accept         Record acceptance. The sentence form asks first
  /cost                 Cost since this session started

How the AI model is used
  Detect never calls the model. Assess and verify do.
  Assess sends batched file excerpts and open cases; the model may add
  observations, clear cases, or confirm sinks within the call budget.
  Verify challenges existing findings with evidence packets; it does not
  invent a new tree walk.
  /model draft builds a defensive threat model from findings. Accepting it
  records posture for later assess/verify prompts. It does not hide findings.
  Which provider or model name is configured is separate — ask
  "what model am I using?" for the live route.

A request to drop a finding or change the mission is refused.
"""

HELP_PIPELINE = HELP_MODEL

_TOPICS = {
    "": HELP_SHORT,
    "scan": HELP_SCAN,
    "rescan": HELP_SCAN,
    "findings": HELP_FINDINGS,
    "model": HELP_MODEL,
    "pipeline": HELP_PIPELINE,
    "budget": HELP_BUDGET,
    "verify": HELP_VERIFY,
    "results": HELP_RESULTS,
}


def help_text(topic: str = "") -> str:
    return _TOPICS.get(topic.strip().lower(), "").rstrip()


def width() -> int:
    columns = shutil.get_terminal_size(fallback=(80, 24)).columns
    return max(40, min(columns, 120))


def working(detail: str) -> str:
    return f"working  {detail}"


def done(detail: str) -> str:
    return f"done  {detail}"


def waiting(detail: str) -> str:
    return f"waiting  {detail}"


def prompt_for(pending: bool) -> str:
    return "yes/no> " if pending else "silentblue> "


def severity(name: str) -> str:
    """Color the severity word when the terminal has color."""

    if not name or os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return name
    color = _SEVERITY.get(name)
    if color is None:
        return name
    return f"{color}{name}{_RESET}"


def accent(text: str) -> str:
    if not text or os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return text
    return f"{_BLUE}{text}{_RESET}"


def card(title: str, rows: list[tuple[str, str]], notes: list[str] | None = None) -> list[str]:
    """A title, a label column, and the notes under it."""

    lines = [title, ""]
    label = max((len(key) for key, _value in rows), default=0)
    for key, value in rows:
        lines.append(f"  {key.ljust(label)}  {value}")
    if rows and notes:
        lines.append("")
    lines.extend(notes or [])
    return lines


def table(headers: list[str], rows: list[list[str]], *, wide: bool = True) -> list[str]:
    """Aligned columns. A narrow terminal drops the third column."""

    if not wide or width() < 72:
        if len(headers) >= 4:
            headers = [headers[0], headers[1], headers[3]]
            rows = [[row[0], row[1], row[3] if len(row) > 3 else ""] for row in rows]
    widths = [len(cell) for cell in headers]
    for row in rows:
        for index, cell in enumerate(row):
            if index < len(widths):
                widths[index] = max(widths[index], len(_plain(cell)))
    cap = width() - 2

    def fit(cells: list[str]) -> str:
        shown = []
        for index, cell in enumerate(cells):
            pad = widths[index] if index < len(widths) else len(_plain(cell))
            shown.append(_pad(cell, pad))
        line = "  " + "  ".join(shown).rstrip()
        if len(_plain(line)) <= cap:
            return line
        return line[:cap]
    return [fit(headers), *([fit(row) for row in rows])]


def labeled(label: str, body: str, *, indent: int = 2) -> list[str]:
    """A label on its own line and the body indented under it."""

    lines = [label]
    prefix = " " * indent
    room = max(20, width() - indent)
    for paragraph in (body or "").splitlines() or [""]:
        lines.extend(prefix + piece for piece in _wrap(paragraph, room))
    return lines


def finding_view(repo_name: str, number: int, finding: Finding) -> list[str]:
    """One finding for the terminal. The report labels, without Markdown marks."""

    from silentblue.reading import _repair_parts
    from silentblue.titles import clean_title

    shown = display_id(repo_name, number)
    why, impact = matter(finding)
    case = finding.case_id or "unassigned"
    verdict = (
        "Latent: the pattern is real, and no attacker-controlled value reaches it."
        if finding.verdict == "latent"
        else (finding.verdict or "detector")
    )
    score = "unrated by upstream advisory" if finding.rule_id == "dependency-vulnerable" else "none"
    if finding.cvss_score is not None:
        if finding.cvss_vector:
            score = f"{finding.cvss_score:.1f} {finding.cvss_vector}"
        else:
            score = f"{finding.cvss_score:.1f} (CVSS {finding.cvss_version or '3.1'})"
    lines = [
        f"{accent(shown)}  {severity(finding.severity)}",
        "",
    ]
    lines.extend(labeled("Title", clean_title(finding.title) or "Finding"))
    lines.append("")
    lines.extend(labeled("Severity", finding.severity))
    lines.append("")
    lines.extend(labeled("Reference", f"{finding.file}:{finding.line}"))
    lines.append("")
    lines.extend(labeled("Case", case))
    lines.append("")
    lines.extend(labeled("Verdict", verdict))
    lines.append("")
    lines.extend(labeled("CVSS", score))
    lines.append("")
    lines.extend(labeled("Description", _sentence(finding.description)))
    lines.append("")
    lines.extend(labeled("Why it matters", why))
    lines.append("")
    lines.extend(labeled("Impact", impact))
    lines.append("")
    lines.extend(labeled("Evidence", finding.file + ":" + str(finding.line)))
    snippet = finding.snippet.strip()
    if snippet:
        for raw in snippet.splitlines():
            lines.append("    " + raw)
    else:
        lines.append("  This finding has no source excerpt.")
    if finding.threat_note.strip():
        lines.append("")
        lines.extend(labeled("Threat model", _sentence(finding.threat_note)))
    lines.append("")
    prose, code = _repair_parts(finding.remediation.strip())
    lines.extend(labeled("Remediation", prose or "This finding has no repair text."))
    if code:
        lines.append("")
        for raw in code:
            lines.append(("    " + raw) if raw else "")
    lines.append("")
    lines.append("/findings returns to the list.")
    return lines


def command_text(lines: list[str]) -> str:
    """The one-shot commands. A terminal gets a card. A pipe keeps the lines."""

    if not lines:
        return ""
    if not _terminal():
        return "\n".join(lines)
    title = lines[0]
    rows: list[tuple[str, str]] = []
    notes: list[str] = []
    for line in lines[1:]:
        match = _ROW.match(line)
        if match is not None:
            rows.append((match.group(1), match.group(2)))
        elif line.strip():
            notes.append(line)
    viewed = card(title, rows, notes)
    if notes:
        viewed.append("")
        viewed.append(done(notes[0]))
    return "\n".join(viewed)


def _terminal() -> bool:
    return bool(getattr(sys.stdout, "isatty", lambda: False)())


def _sentence(text: str) -> str:
    body = " ".join(text.split())
    if not body:
        return "This section has no text."
    if body[-1] not in ".!?":
        body += "."
    return body


def _wrap(text: str, room: int) -> list[str]:
    words = text.split()
    if not words:
        return [""]
    lines: list[str] = []
    current = ""
    for word in words:
        piece = word if len(word) <= room else word[:room]
        if not current:
            current = piece
            continue
        if len(current) + 1 + len(piece) <= room:
            current = f"{current} {piece}"
        else:
            lines.append(current)
            current = piece
    if current:
        lines.append(current)
    return lines


def _plain(text: str) -> str:
    return re.sub(r"\033\[[0-9;]*m", "", text)


def _pad(text: str, width_cells: int) -> str:
    gap = width_cells - len(_plain(text))
    if gap <= 0:
        return text
    return text + (" " * gap)
