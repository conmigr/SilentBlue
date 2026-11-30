"""Name a runtime path before a pattern is scored as network-reachable.

A test, a local script, or a manual probe is hygiene and has no CVSS score.
A real pattern whose callers pass only constants or trusted config is not a
network finding. A dependency that is already outside the affected range, or
that this process does not import when the advisory is a server feature, is
already clear.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from silentblue.models import DroppedFinding, Finding
from silentblue.paths import is_reparse_point, is_within
from silentblue.roles import path_role

_REACH_RULES = frozenset(
    {
        "sql-unparameterized",
        "nosql-unparameterized",
        "shell-command",
        "shell-enabled",
        "dynamic-eval",
        "tls-verify-disabled",
        "html-parsed-from-string",
        "debug-enabled",
        "credential-logged",
        "template-from-string",
        "ldap-filter-assembled",
    }
)
_UNTRUSTED = re.compile(
    r"(?i)\b(?:request|input|argv|params|form|query|body|payload|user_input|args\.get)\b"
)
_CONFIG = re.compile(r"(?i)\b(?:os\.environ|getenv|config|settings)\b")
_NAME = re.compile(r"(?i)(?:\+\s*([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})")
_LOCAL_PARTS = frozenset({"scripts", "script", "tools", "tool", "probes", "probe", "bin"})
_LOCAL_NAME = re.compile(r"(?i)^(probe|manual|smoke|check)_")
_SERVER = re.compile(r"(?i)development server|dev server|runserver|debug server|werkzeug debugger")
_IMPORT = re.compile(r"(?im)^\s*(?:import|from)\s+([A-Za-z_][\w.]*)")
_REQUIRE = re.compile(r"""(?i)(?:require\s*\(\s*['\"]([^'\"]+)['\"]|from\s+['\"]([^'\"]+)['\"])""")

_HYGIENE = (
    "The path is a test, a local script, or a manual probe. "
    "This is local hygiene and has no CVSS score."
)
_CONSTANT = (
    "Every current caller passes a constant, a trusted config value, or no caller-supported argument. "
    "This is not scored as network-reachable."
)


def product_gap(finding: Finding) -> bool:
    """A product row that is still a network finding."""

    role = finding.role or path_role(finding.file)
    if role not in {"", "product"}:
        return False
    return finding.verdict not in {"hygiene", "exploitability", "already_clear"}


def apply_reach(
    repo: Path,
    findings: list[Finding],
    files: list[str],
) -> tuple[list[Finding], list[DroppedFinding]]:
    """Classify open rows. Already-clear rows move to the dropped list."""

    root = repo.expanduser().resolve()
    sources = _sources(root, files)
    calls = _calls(sources)
    kept: list[Finding] = []
    dropped: list[DroppedFinding] = []
    for finding in findings:
        revised, gone = _one(root, finding, sources, calls)
        if gone is not None:
            dropped.append(gone)
            continue
        kept.append(revised)
    return kept, dropped


def _one(
    repo: Path,
    finding: Finding,
    sources: dict[str, str],
    calls: dict[str, list[str]],
) -> tuple[Finding, DroppedFinding | None]:
    if finding.verdict == "already_clear":
        return finding, _drop(finding)
    package = finding.component.name if finding.component is not None else ""
    if finding.rule_id == "dependency-vulnerable" and package and package != finding.file:
        if not _imported(sources, package) and _SERVER.search(finding.description):
            return finding, _drop(finding)
        if not _imported(sources, package):
            return _mark(finding, "exploitability", _CONSTANT), None
    role = path_role(finding.file)
    if role == "test" or _local(finding.file):
        return _mark(finding, "hygiene", _HYGIENE), None
    if finding.rule_id not in _REACH_RULES or role == "docs":
        return finding, None
    text = sources.get(finding.file)
    if text is None:
        text = _read(repo, finding.file)
    if text is None:
        return _mark(finding, "exploitability", _CONSTANT), None
    lines = text.splitlines()
    if finding.line < 1 or finding.line > len(lines):
        return finding, None
    if _untrusted(text, finding.line, calls):
        return finding, None
    return _mark(finding, "exploitability", _CONSTANT), None


def _mark(finding: Finding, verdict: str, sentence: str) -> Finding:
    description = finding.description.strip()
    if sentence not in description:
        description = f"{description} {sentence}".strip()
    severity = "info" if verdict == "hygiene" else finding.severity
    return finding.model_copy(
        update={
            "verdict": verdict,
            "description": description,
            "severity": severity,
            "remediation": _viable_direction(verdict, finding.remediation),
            "cvss_score": None,
            "cvss_vector": "",
            "cvss_version": "",
        }
    )


def _viable_direction(verdict: str, current: str) -> str:
    if verdict == "hygiene":
        return (
            "Leave this file. The repository intends this local behavior, and the production path "
            "already has the control. Changing this test, script, or probe would break that run."
        )
    if verdict == "exploitability":
        return (
            "Do not rewrite this call as a network fix. The value is a constant or trusted config, "
            "so a patch here does not close a network path and can change a run that is already doing what it should."
        )
    return current


def _drop(finding: Finding) -> DroppedFinding:
    return DroppedFinding(
        rule_id=finding.rule_id,
        file=finding.file,
        line=finding.line,
        reason="already_clear",
    )


def _local(path: str) -> bool:
    parts = [part.lower() for part in path.replace("\\", "/").split("/") if part]
    name = parts[-1] if parts else ""
    return any(part in _LOCAL_PARTS for part in parts[:-1]) or _LOCAL_NAME.search(name) is not None


def _untrusted(text: str, line_no: int, calls: dict[str, list[list[str]]]) -> bool:
    lines = text.splitlines()
    if line_no < 1 or line_no > len(lines):
        return False
    line = lines[line_no - 1]
    if _UNTRUSTED.search(line) and not _CONFIG.search(line):
        return True
    names = [item for pair in _NAME.findall(line) for item in pair if item]
    if not names:
        return False
    func = _enclosing(text, line_no)
    positions = _param_indexes(text, func, names) if func else []
    callers = calls.get(func, []) if func else []
    if not callers or not positions:
        return True
    for arguments in callers:
        for index in positions:
            if index >= len(arguments):
                return True
            value = arguments[index]
            if _CONFIG.search(value):
                continue
            if _UNTRUSTED.search(value) or not _literal_args(value):
                return True
    return False


def _literal_args(value: str) -> bool:
    return re.fullmatch(r"""['\"].*['\"]|\d+|None|True|False""", value.strip()) is not None


def _param_indexes(text: str, func: str, names: list[str]) -> list[int]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    wanted = set(names)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or node.name != func:
            continue
        indexes = [
            index
            for index, arg in enumerate(node.args.args)
            if arg.arg in wanted
        ]
        if indexes:
            return indexes
    return []


def _enclosing(text: str, line_no: int) -> str:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return ""
    found = ""
    best = 10**9

    class _Walk(ast.NodeVisitor):
        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self._take(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self._take(node)

        def _take(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
            nonlocal found, best
            end = node.end_lineno or node.lineno
            span = end - node.lineno
            if node.lineno <= line_no <= end and span < best:
                found = node.name
                best = span
            self.generic_visit(node)

    _Walk().visit(tree)
    return found


def _sources(repo: Path, files: list[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    for relative in files:
        if not relative.endswith((".py", ".js", ".ts", ".tsx")):
            continue
        text = _read(repo, relative)
        if text is not None:
            found[relative] = text
    return found


def _read(repo: Path, relative: str) -> str | None:
    path = repo / relative
    if not is_within(repo, path) or is_reparse_point(path) or not path.is_file():
        return None
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _calls(sources: dict[str, str]) -> dict[str, list[list[str]]]:
    found: dict[str, list[list[str]]] = {}
    for text in sources.values():
        if "(" not in text:
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _callee(node.func)
            if not name:
                continue
            found.setdefault(name, []).append([ast.unparse(arg) for arg in node.args])
    return found


def _callee(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _imported(sources: dict[str, str], name: str) -> bool:
    root = name.split(".")[0].lower().replace("-", "_")
    if not root:
        return False
    for text in sources.values():
        for match in _IMPORT.finditer(text):
            if match.group(1).split(".")[0].lower() == root:
                return True
        for match in _REQUIRE.finditer(text):
            imported = (match.group(1) or match.group(2) or "").split("/")[0].lower()
            if imported == name.lower() or imported.replace("-", "_") == root:
                return True
    return False
