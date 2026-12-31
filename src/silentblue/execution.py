"""Follow request data to a code-execution sink and rate that path.

A missing login on a data route stays an access-control finding. This check
opens a separate finding only when caller data reaches eval, exec, a shell,
unsafe deserialization, or a template compiled from a string. No
authentication on that entry point is critical. An authenticated caller who
can still supply the executed value stays high.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from silentblue.access import (
    Analysis,
    Checked,
    _REQUEST_INPUT,
    _assigned,
    _calls_in,
    _input_name,
    _names,
    _split,
    analyze,
)
from silentblue.entrypoints import Func, Inventory, Ref
from silentblue.models import Finding
from silentblue.redact import redact

RULE = "request-reaches-code-execution"
_MAX_DEPTH = 8
_MAX_VISITS = 80
_CRITICAL_SCORE = 9.8
_CRITICAL_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_HIGH_SCORE = 8.8
_HIGH_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
_SINK_RULES = frozenset(
    {
        "dynamic-eval",
        "shell-command",
        "shell-enabled",
        "unsafe-deserialization",
        "template-from-string",
        RULE,
    }
)
_EVAL = re.compile(r"(?<![.\w])(?:eval|exec)\s*\(")
_JS_FUNCTION = re.compile(r"(?i)\bnew\s+Function\s*\(")
_VM = re.compile(r"(?i)\b(?:vm\.)?runIn(?:New|This)?Context\s*\(")
_SHELL = re.compile(
    r"(?i)\bos\.system\s*\(|\bsubprocess\.\w+\s*\(|\bchild_process\s*\.\s*exec(?:Sync)?\s*\(|\bexecSync\s*\("
)
_SHELL_ON = re.compile(r"(?i)\bshell\s*=\s*True\b|\bos\.system\s*\(|\bchild_process\s*\.\s*exec|\bexecSync\s*\(")
_LOAD = re.compile(
    r"(?i)\bpickle\.loads?\s*\(|\bmarshal\.loads?\s*\(|\byaml\.load\s*\(|\bjsonpickle\.decode\s*\(|"
    r"\bunserialize\s*\(|\bBinaryFormatter\b|\bObjectInputStream\b|\bMarshal\.load\s*\("
)
_YAML_SAFE = re.compile(r"(?i)safe_load|SafeLoader")
_TEMPLATE = re.compile(r"(?i)\brender_template_string\s*\(|\bjinja2\.Template\s*\(|\bTemplate\s*\(")
_EXEC_FIELD = re.compile(r"(?i)^(?:code|source|script|expression|template|cmd|command|snippet|program)$")
_LITERAL_CALL = re.compile(
    r"""(?is)(?:eval|exec|pickle\.loads?|yaml\.load|marshal\.loads?|render_template_string|jinja2\.Template)\s*\(\s*(['\"]).*?\1\s*[,)]"""
)
_KEY = re.compile(r"""(?:\.get(?:list)?\s*\(\s*|\[\s*)['\"]([\w-]+)['\"]|['\"]([\w-]+)['\"]\s*:""")
_SKIP_CALL = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "return",
        "function",
        "print",
        "len",
        "str",
        "int",
        "dict",
        "list",
        "isinstance",
        "await",
        "super",
        "eval",
        "exec",
    }
)
_REPAIR = (
    "Require authentication on the entry point, and do not execute caller text. "
    "Parse structured input with a data parser, or pass a command as an argument list with the shell off. "
    "A sandbox or an internal network name is not a substitute for either control."
)


@dataclass
class _Hit:
    file: str
    line: int
    sink: str
    entries: list[Checked] = field(default_factory=list)
    trail: list[Ref] = field(default_factory=list)


def execution_findings(repo: Path, paths: list[str]) -> list[Finding]:
    """Return request-path execution findings for the inventoried entry points."""

    return findings_from_analysis(analyze(repo, paths))


def findings_from_analysis(analysis: Analysis) -> list[Finding]:
    if not analysis.checked:
        return []
    hits = _collect(analysis)
    return [_finding(analysis.inventory, hit) for hit in hits]


def merge_execution(findings: list[Finding], extra: list[Finding]) -> list[Finding]:
    """Add path findings and raise a same-line execution hit that an open route reaches."""

    if not extra:
        return findings
    covered = {(item.file, item.line) for item in extra}
    kept: list[Finding] = []
    for finding in findings:
        if finding.rule_id in _SINK_RULES and (finding.file, finding.line) in covered:
            continue
        kept.append(finding)
    return [*kept, *extra]


def upgrade_exposed(findings: list[Finding], analysis: Analysis) -> list[Finding]:
    """Raise a same-line execution finding when its handler has no authentication."""

    open_handlers = [
        item
        for item in analysis.checked
        if not item.guards and item.entry.kind not in {"tool", "function", "graphql"}
    ]
    if not open_handlers:
        return findings
    upgraded: list[Finding] = []
    for finding in findings:
        if finding.rule_id not in _SINK_RULES or finding.rule_id == RULE:
            upgraded.append(finding)
            continue
        handler = _handler_for(open_handlers, finding.file, finding.line)
        if handler is None:
            upgraded.append(finding)
            continue
        upgraded.append(_rate(finding, unauthenticated=True, entry=handler.entry.label))
    return upgraded


def _collect(analysis: Analysis) -> list[_Hit]:
    inv = analysis.inventory
    published: dict[str, list[Checked]] = {}
    hits: dict[tuple[str, int], _Hit] = {}
    for item in analysis.checked:
        if item.entry.kind in {"tool", "function", "graphql"}:
            continue
        walker = _Walker(inv, item, published, hits)
        taint = {name: name for name in item.entry.inputs}
        walker.walk(item.entry.handler, taint, [], 0)
    _follow_published(inv, published, hits)
    return sorted(hits.values(), key=lambda hit: (hit.file, hit.line))


class _Walker:
    def __init__(
        self,
        inv: Inventory,
        item: Checked | None,
        published: dict[str, list[Checked]],
        hits: dict[tuple[str, int], _Hit],
        owners: list[Checked] | None = None,
    ) -> None:
        self.inv = inv
        self.item = item
        self.published = published
        self.hits = hits
        self.owners = owners or ([item] if item is not None else [])
        self.visits = 0
        self.seen: set[tuple[tuple[str, int, str], tuple[str, ...]]] = set()

    def walk(self, func: Func, taint: dict[str, str], trail: list[Ref], depth: int) -> None:
        key = (func.key, tuple(sorted(taint)))
        if key in self.seen or self.visits >= _MAX_VISITS:
            return
        self.seen.add(key)
        self.visits += 1
        taint = dict(taint)
        for stmt in func.stmts:
            text = stmt.text
            lhs, rhs = _assigned(text)
            from_req = bool(_REQUEST_INPUT.search(rhs))
            used = _names(rhs)
            origin = next((taint[name] for name in sorted(used & taint.keys())), "")
            if from_req and not origin:
                origin = _input_name(rhs) or (lhs[0] if lhs else "request")
            key_name = _key_name(text)
            if key_name and key_name in taint:
                origin = origin or key_name
            elif key_name and (origin or from_req) and _EXEC_FIELD.match(key_name):
                origin = key_name
            if origin or from_req:
                sink = _sink(text)
                if sink and not _literal_sink(text):
                    self._hit(func.file, stmt.line, sink, trail)
            if depth < _MAX_DEPTH:
                self._follow(func, stmt.line, text, taint, trail, depth)
            if lhs and origin:
                for name in lhs:
                    taint[name] = origin
                if _names(text) & taint.keys() or from_req:
                    for written in _written_keys(text):
                        if _EXEC_FIELD.match(written):
                            self._publish(written)
            elif lhs and from_req:
                for name in lhs:
                    taint[name] = _input_name(rhs) or name

    def _follow(
        self,
        func: Func,
        line: int,
        text: str,
        taint: dict[str, str],
        trail: list[Ref],
        depth: int,
    ) -> None:
        for call, args in _calls_in(text):
            short = call.rsplit(".", 1)[-1]
            if short in _SKIP_CALL:
                continue
            tainted_args = bool(_names(args) & taint.keys()) or bool(_REQUEST_INPUT.search(args))
            if not tainted_args:
                continue
            for callee in self.inv.resolve_all(call, func.file, func.owner):
                if callee.key == func.key:
                    continue
                bound = _bind(callee, args, taint)
                if not bound:
                    continue
                for param, origin in bound.items():
                    if origin and _EXEC_FIELD.match(param):
                        self._publish(param)
                step = [*trail, Ref(func.file, line, f"{func.name} calls {callee.name}")]
                self.walk(callee, bound, step, depth + 1)

    def _publish(self, key: str) -> None:
        if not key or self.item is None:
            return
        owners = self.published.setdefault(key, [])
        if all(owner.key != self.item.key for owner in owners):
            owners.append(self.item)

    def _hit(self, file: str, line: int, sink: str, trail: list[Ref]) -> None:
        current = self.hits.get((file, line))
        if current is None:
            current = _Hit(file, line, sink, [], list(trail))
            self.hits[(file, line)] = current
        for owner in self.owners:
            if all(existing.key != owner.key for existing in current.entries):
                current.entries.append(owner)


def _follow_published(
    inv: Inventory,
    published: dict[str, list[Checked]],
    hits: dict[tuple[str, int], _Hit],
) -> None:
    if not published:
        return
    for src in inv.sources.values():
        for func in src.funcs:
            seeds: dict[str, str] = {}
            owners: list[Checked] = []
            for stmt in func.stmts:
                for key in _read_keys(stmt.text):
                    if not _EXEC_FIELD.match(key):
                        continue
                    for item in published.get(key, []):
                        seeds[key] = key
                        if all(owner.key != item.key for owner in owners):
                            owners.append(item)
                        lhs, _rhs = _assigned(stmt.text)
                        for name in lhs:
                            seeds[name] = key
            if not seeds or not owners:
                continue
            walker = _Walker(inv, None, published, hits, owners)
            walker.item = owners[0]
            walker.walk(func, seeds, [Ref(func.file, func.start, func.name)], 0)


def _bind(callee: Func, args: str, taint: dict[str, str]) -> dict[str, str]:
    bound: dict[str, str] = {}
    params = [param for param in callee.params if param not in {"self", "cls", "this"}]
    for pos, arg in enumerate(_split(args)):
        kw = re.match(r"^([A-Za-z_]\w*)\s*=(?!=)\s*(.+)$", arg)
        if kw is not None:
            pname, val = kw.group(1), kw.group(2)
        elif pos < len(params):
            pname, val = params[pos], arg
        else:
            continue
        used = _names(val)
        if _REQUEST_INPUT.search(val):
            bound[pname] = _input_name(val) or pname
        elif used & taint.keys():
            bound[pname] = taint[sorted(used & taint.keys())[0]]
        key_name = _key_name(val)
        if key_name and (pname in bound or used & taint.keys() or _REQUEST_INPUT.search(val)):
            bound[pname] = key_name
    return bound


def _sink(text: str) -> str:
    if _LITERAL_CALL.search(text):
        return ""
    if _EVAL.search(text) or _JS_FUNCTION.search(text) or _VM.search(text):
        return "dynamic code execution"
    if _SHELL.search(text) and _SHELL_ON.search(text):
        return "a shell command"
    if _LOAD.search(text) and not (_YAML_SAFE.search(text) and "yaml.load" in text):
        return "unsafe deserialization"
    if _TEMPLATE.search(text):
        return "a template compiled from a string"
    return ""


def _literal_sink(text: str) -> bool:
    return _LITERAL_CALL.search(text) is not None


def _key_name(text: str) -> str:
    match = _KEY.search(text)
    if match is None:
        return ""
    return match.group(1) or match.group(2) or ""


def _read_keys(text: str) -> list[str]:
    return [match.group(1) for match in re.finditer(r"""(?:\.get(?:list)?\s*\(\s*|\[\s*)['\"]([\w-]+)['\"]""", text)]


def _written_keys(text: str) -> list[str]:
    return [match.group(1) for match in re.finditer(r"""['\"]([\w-]+)['\"]\s*:""", text)]


def _handler_for(items: list[Checked], file: str, line: int) -> Checked | None:
    for item in items:
        handler = item.entry.handler
        if handler.file == file and handler.start <= line <= handler.end:
            return item
    return None


def _finding(inv: Inventory, hit: _Hit) -> Finding:
    unauthenticated = any(not item.guards for item in hit.entries)
    labels = ", ".join(item.entry.label for item in hit.entries[:4])
    path = " -> ".join(
        [*(f"{item.entry.label} ({item.entry.file}:{item.entry.line})" for item in hit.entries[:2]),
         *(f"{ref.note} ({ref.file}:{ref.line})" for ref in hit.trail[:6]),
         f"{hit.sink} ({hit.file}:{hit.line})"]
    )
    if unauthenticated:
        title = "Unauthenticated request reaches code execution"
        lead = (
            f"{labels} has no authentication check, and caller data reaches {hit.sink}."
        )
        severity = "critical"
        score, vector = _CRITICAL_SCORE, _CRITICAL_VECTOR
    else:
        title = "Authenticated request reaches code execution"
        lead = (
            f"{labels} authenticates the caller, and caller data still reaches {hit.sink}."
        )
        severity = "high"
        score, vector = _HIGH_SCORE, _HIGH_VECTOR
    snippet = redact(inv.line(hit.file, hit.line).strip())[:240]
    return Finding(
        rule_id=RULE,
        control_family="injection",
        severity=severity,  # type: ignore[arg-type]
        title=title,
        file=hit.file,
        line=max(1, hit.line),
        description=redact(f"{lead} Request path: {path}.")[:1500],
        remediation=f"{_REPAIR} Change {hit.file}:{hit.line}.",
        snippet=snippet,
        confidence=0.8,
        verdict="detector",
        cvss_score=score,
        cvss_vector=vector,
        cvss_version="3.1",
    )


def _rate(finding: Finding, *, unauthenticated: bool, entry: str) -> Finding:
    if not unauthenticated:
        return finding
    note = f" {entry} has no authentication check, and this line executes caller data."
    description = finding.description if note.strip() in finding.description else finding.description.rstrip() + note
    return finding.model_copy(
        update={
            "severity": "critical",
            "cvss_score": _CRITICAL_SCORE,
            "cvss_vector": _CRITICAL_VECTOR,
            "cvss_version": "3.1",
            "description": description[:1500],
            "title": "Unauthenticated request reaches code execution",
        }
    )
