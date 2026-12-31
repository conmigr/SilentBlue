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

from silentblue.manifests import (
    RUNTIME_RUNNERS,
    active_requirement_files,
    import_roots_for,
    is_inactive_manifest,
)
from silentblue.models import DroppedFinding, Finding, ScopeConfig, ScopeResult
from silentblue.paths import is_reparse_point, is_within, parse_python_ast
from silentblue.roles import classify_role, load_gitattributes, path_role, read_header

_POSTURE_RULES = frozenset(
    {
        "tls-verify-disabled",
        "debug-enabled",
        "cors-wildcard",
        "cookie-flag-disabled",
        "cookie-samesite-missing",
        "csrf-disabled",
        "jwt-verify-disabled",
        "jwt-alg-key-mismatch",
        "weak-password-hash",
        "weak-cipher",
        "weak-token-random",
        "static-crypto-iv",
        "non-constant-time-compare",
        "rate-limit-disabled",
        "container-runs-as-root",
        "container-privileged",
        "framework-authz-disabled",
        "workflow-permissions-wide",
        "workflow-action-unpinned",
        "workflow-run-trigger",
        "install-verification-disabled",
        "dependency-cleartext",
        "uninitialized-local",
        "credential-logged",
        "token-in-web-storage",
        "ca-bundle-missing",
        "hardcoded-secret",
        "default-credential",
        "endpoint-missing-auth",
        "auth-enforced-in-ui-only",
        "app-auth-not-found",
        "auth-fails-open",
        "identity-from-request",
        "idor-missing-owner-check",
        "retrieval-without-owner-scope",
        "request-reaches-code-execution",
    }
)
# Raised by the access review against a known request path.
_MODEL_ACCESS_RULES = frozenset({"assessment-auth-bypass", "assessment-idor", "assessment-data-exposure"})
_REACH_RULES = frozenset(
    {
        "sql-unparameterized",
        "nosql-unparameterized",
        "shell-command",
        "shell-enabled",
        "dynamic-eval",
        "html-parsed-from-string",
        "template-from-string",
        "ldap-filter-assembled",
        "request-url-from-input",
        "path-from-request",
        "redirect-from-request",
        "unsafe-deserialization",
        "object-id-without-owner",
        "unsafe-libc",
        "format-string",
        "buffer-overflow-risk",
    }
)
_UNTRUSTED = re.compile(
    r"(?i)\b(?:request|req\.(?:query|body|params|headers)|input\s*\(|sys\.argv|argv|params|form|query|body|payload|user_input|args\.get)\b"
)
_CONFIG = re.compile(
    r"(?i)(?:\bos\.environ\b|\bos\.getenv\b|\bprocess\.env\b|\bos\.Getenv\b"
    r"|\bviper\.Get\w*\b|\bENV\[|\bSystem\.getenv\b|\bgetenv\s*\("
    r"|\b(?:config|settings)\.(?:get|load|read|[A-Z_]{2,})\b)"
)
_NAME = re.compile(r"(?i)(?:\+\s*([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\}|%\s*\(?([A-Za-z_]\w*))")
_PROBE_PARTS = frozenset({"probes", "probe", "fixtures", "fixture"})
_PROBE_NAME = re.compile(r"(?i)^(?:probe|manual)_")
_IMPORT = re.compile(r"(?im)^\s*(?:import|from)\s+([A-Za-z_][\w.]*)")
_REQUIRE = re.compile(r"""(?i)(?:require\s*\(\s*['\"]([^'\"]+)['\"]|from\s+['\"]([^'\"]+)['\"])""")
_ROUTE_DEC = re.compile(
    r"(?i)(?:^|\.)(?:route|get|post|put|patch|delete|head|options|websocket|api_route|command|argument|option)$"
)
_SINK_CALLEES = frozenset(
    {
        "conn",
        "connection",
        "cursor",
        "db",
        "execute",
        "executemany",
        "executescript",
        "query",
        "eval",
        "exec",
        "system",
        "popen",
        "run",
        "call",
        "check_call",
        "check_output",
        "loads",
        "load",
        "os",
        "subprocess",
        "pickle",
        "yaml",
        "hmac",
        "compare_digest",
        "requests",
        "httpx",
        "urllib",
        "urlopen",
    }
)

HYGIENE_SENTENCE = (
    "The path is a test, a local script, or a manual probe. "
    "This is local hygiene and has no CVSS score."
)
LATENT_SENTENCE = (
    "Latent: the pattern is real, and no attacker-controlled value reaches it."
)
NO_SAFE_PATCH = (
    "No safe patch. The pattern is recorded, and the suggested edit would change a working run."
)
_ENV_NAME = re.compile(
    r"""os\.environ\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\]"""
    r"""|os\.getenv\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"""
    r"""|ENV_FILE_PATH"""
)
_EXECUTE = re.compile(r"(?i)\b(?:execute|executemany|query)\s*\(([^)\n]*)\)")
_IDENT = re.compile(r"\b([A-Za-z_]\w*)\b")
_LOCAL_HOST = re.compile(r"(?i)localhost|127\.0\.0\.1")
_TLS_FLIP = re.compile(r"(?i)sslmode\s*=\s*['\"]?require|verify\s*=\s*True|check_hostname\s*=\s*True")
_BOUND_CALL = re.compile(r"(?i)\b(?:execute|executemany|query)\s*\([^)\n]*,[^)\n]*\)")


def product_gap(finding: Finding) -> bool:
    """A product row that is still a network finding."""

    if finding.verification is not None:
        if finding.verification.verdict in {
            "false_positive_pattern",
            "false_positive_scope",
            "low_risk_hygiene",
        }:
            return False
        if finding.verification.actual_role and finding.verification.actual_role not in {"", "product"}:
            return False
        if finding.verification.verdict == "escalated_from_latent":
            role = finding.role or path_role(finding.file)
            return role in {"", "product"}
    role = finding.role or path_role(finding.file)
    if role not in {"", "product"}:
        return False
    return finding.verdict not in {"hygiene", "latent", "already_clear"}


def apply_reach(
    repo: Path,
    findings: list[Finding],
    files: list[str],
    scope: ScopeResult | None = None,
    scope_config: ScopeConfig | None = None,
) -> tuple[list[Finding], list[DroppedFinding]]:
    """Classify open rows. Already-clear and inactive-manifest rows move to the dropped list."""

    root = repo.expanduser().resolve()
    active_reqs = active_requirement_files(root, scope) if scope is not None else None
    py_paths = _python_paths(files, scope)
    sources = _sources(root, files, py_paths=py_paths)
    ops_text = _ops_sources(root, files)
    calls = _calls(sources, py_paths=py_paths)
    gitattrs = load_gitattributes(root)
    role_cache: dict[str, str] = {}

    def role_for(relative: str) -> str:
        cached = role_cache.get(relative)
        if cached is not None:
            return cached
        text = sources.get(relative)
        if text is None:
            text = read_header(root, relative)
        resolved = classify_role(relative, text=text, gitattributes=gitattrs, config=scope_config)
        role_cache[relative] = resolved
        return resolved

    from silentblue.access import analyze, is_access_finding

    inventory = []

    def served_by(finding: Finding) -> str:
        """Handler that reaches an access-control finding, tainted input or not."""

        if not is_access_finding(finding):
            return ""
        if not inventory:
            inventory.append(analyze(root, list(files), scope_config))
        return inventory[0].entry_for(finding.file, finding.line)

    kept: list[Finding] = []
    dropped: list[DroppedFinding] = []
    for finding in findings:
        revised, gone = _one(
            root,
            finding,
            sources,
            ops_text,
            calls,
            active_reqs,
            role_for,
            py_paths=py_paths,
            served_by=served_by,
        )
        if gone is not None:
            dropped.append(gone)
            continue
        kept.append(revised)
    return kept, dropped


def _one(
    repo: Path,
    finding: Finding,
    sources: dict[str, str],
    ops_text: str,
    calls: dict[str, list[tuple[str, list[str], dict[str, str]]]],
    active_reqs: set[str] | None,
    role_for,
    *,
    py_paths: set[str],
    served_by=None,
) -> tuple[Finding, DroppedFinding | None]:
    if finding.verdict == "already_clear":
        return finding, _drop(finding)
    if is_inactive_manifest(finding.file, active_reqs):
        return finding, DroppedFinding(
            rule_id=finding.rule_id,
            file=finding.file,
            line=finding.line,
            reason="inactive_manifest",
        )
    package = finding.component.name if finding.component is not None else ""
    role = role_for(finding.file)
    if finding.role != role:
        finding = finding.model_copy(update={"role": role})
    if finding.rule_id == "dependency-vulnerable" and package and package != finding.file:
        if not _imported(sources, package, ops_text=ops_text):
            return finding, _drop(finding)
        return _guard(finding, sources), None
    if finding.rule_id == "hardcoded-secret":
        return _guard(finding, sources), None
    if role == "test" or _probe(finding.file):
        found = _control_elsewhere(finding.rule_id, sources, finding.file)
        return _mark(finding, "hygiene", HYGIENE_SENTENCE, production=found), None
    if role in {"vendor", "generated", "specimen"}:
        return _guard(finding, sources), None
    if role == "docs" and finding.origin != "assessment":
        return _guard(finding, sources), None
    if finding.rule_id in _POSTURE_RULES:
        return _guard(finding, sources), None
    text = sources.get(finding.file)
    if text is None:
        text = _read(repo, finding.file)
    scored = finding.origin == "assessment" or finding.rule_id in _REACH_RULES
    if text is None:
        return _guard(finding, sources), None
    lines = text.splitlines()
    if finding.line < 1 or finding.line > len(lines):
        return _guard(finding, sources), None
    is_python = finding.file.endswith(".py") or finding.file in py_paths
    if served_by is not None:
        handler = served_by(finding)
        if handler:
            return _guard(_note_entry(finding, handler), sources), None
        if finding.rule_id in _MODEL_ACCESS_RULES:
            return _guard(finding, sources), None
    entry = _entry(text, finding.line, calls, origin=finding.origin, filename=finding.file, is_python=is_python)
    if entry:
        return _guard(_note_entry(finding, entry), sources), None
    if scored and is_python:
        return _mark(finding, "latent", LATENT_SENTENCE), None
    return _guard(finding, sources), None


def _note_entry(finding: Finding, entry: str) -> Finding:
    sentence = f"The entry point is {entry}."
    description = finding.description.strip()
    if sentence not in description:
        description = f"{description} {sentence}".strip()
    return finding.model_copy(update={"description": description})


def _guard(finding: Finding, sources: dict[str, str]) -> Finding:
    if finding.verdict in {"hygiene", "latent"} or finding.origin != "assessment":
        return finding
    file_text = sources.get(finding.file, "")
    repo_text = "\n".join(sources.values())
    if _unsafe_edit(finding.remediation, file_text, repo_text, finding.snippet):
        return finding.model_copy(update={"remediation": NO_SAFE_PATCH})
    return finding


def _unsafe_edit(remediation: str, file_text: str, repo_text: str, snippet: str) -> bool:
    """A replacement that would change a working run is not shown as the fix."""

    body = remediation.strip()
    if not body or body == NO_SAFE_PATCH:
        return False
    for match in _ENV_NAME.finditer(body):
        name = next((group for group in match.groups() if group), "ENV_FILE_PATH")
        if name not in file_text and name not in repo_text and name not in snippet:
            return True
    for match in _EXECUTE.finditer(body):
        args = match.group(1)
        if "," not in args:
            if "+" in args:
                return True
            continue
        _query, rest = args.split(",", 1)
        for name in _IDENT.findall(rest):
            if name in {"True", "False", "None"}:
                continue
            if name not in file_text and name not in snippet:
                return True
    host = _LOCAL_HOST.search(file_text) or _LOCAL_HOST.search(snippet)
    if host and _TLS_FLIP.search(body) and not _TLS_FLIP.search(file_text) and not _TLS_FLIP.search(snippet):
        return True
    if (
        "http://" in snippet.lower()
        and "https://" not in snippet.lower()
        and _TLS_FLIP.search(body)
        and "https://" not in body.lower()
    ):
        return True
    return False


def _control_elsewhere(rule_id: str, sources: dict[str, str], skip: str) -> bool:
    if "sql" not in rule_id and "query" not in rule_id:
        return False
    for path, text in sources.items():
        if path == skip or path_role(path) != "product":
            continue
        for line in text.splitlines():
            if _BOUND_CALL.search(line) and "+" not in line:
                return True
    return False


def _mark(finding: Finding, verdict: str, sentence: str, *, production: bool = False) -> Finding:
    description = finding.description.strip()
    if sentence not in description:
        description = f"{description} {sentence}".strip()
    if verdict == "hygiene":
        severity = "info"
    elif verdict == "latent":
        severity = "info" if finding.severity == "info" else "low"
    else:
        severity = finding.severity
    return finding.model_copy(
        update={
            "verdict": verdict,
            "description": description,
            "severity": severity,
            "remediation": _viable_direction(verdict, finding.remediation, production=production, rule_id=finding.rule_id),
            "cvss_score": None,
            "cvss_vector": "",
            "cvss_version": "",
        }
    )


def _viable_direction(
    verdict: str,
    current: str,
    *,
    production: bool = False,
    rule_id: str = "",
) -> str:
    if verdict == "hygiene":
        lead = "Test or local probe path."
        if production:
            lead += " The production path already has the control."
        if rule_id in {"tls-verify-disabled", "debug-enabled"}:
            return f"{lead} Confirm this exercises local fixtures only; keep verification enabled on production paths."
        cleaned = current.strip()
        if cleaned and not cleaned.startswith("Test or local probe path."):
            return f"{lead} Confirm this exercises local fixtures only. If this helper supports production code: {cleaned}"
        return f"{lead} Confirm this exercises local fixtures only."
    if verdict == "latent":
        return (
            "No attacker-controlled value reaches this line in the current call graph. "
            "Confirm callers stay constant or trusted config before changing working code; "
            "parameterize or guard the call if an external route is wired to it later."
        )
    return current


def _drop(finding: Finding) -> DroppedFinding:
    return DroppedFinding(
        rule_id=finding.rule_id,
        file=finding.file,
        line=finding.line,
        reason="already_clear",
    )


def _probe(path: str) -> bool:
    parts = [part.lower() for part in path.replace("\\", "/").split("/") if part]
    name = parts[-1] if parts else ""
    return any(part in _PROBE_PARTS for part in parts[:-1]) or _PROBE_NAME.search(name) is not None


def _entry(
    text: str,
    line_no: int,
    calls: dict[str, list[tuple[str, list[str], dict[str, str]]]],
    *,
    origin: str = "detector",
    filename: str = "<source>",
    is_python: bool | None = None,
) -> str:
    """Name the entry that passes outside input. Empty means none reaches this line."""

    lines = text.splitlines()
    if line_no < 1 or line_no > len(lines):
        return ""
    py = (filename.endswith(".py") or filename == "<source>") if is_python is None else is_python
    line = lines[line_no - 1]
    func, is_route = _enclosing_detail(text, line_no, filename=filename, is_python=py)
    if _UNTRUSTED.search(line) and not _CONFIG.search(line):
        return func or f"line {line_no}"
    names = _line_identifiers(text, line_no, line, filename=filename, is_python=py)
    if py:
        names, tainted_local = _expand_locals(text, func, line_no, names, filename=filename)
        if tainted_local:
            return func or tainted_local
    if is_route and names:
        return func or f"line {line_no}"
    if not names:
        return ""
    param_map = _param_specs(text, func, names, filename=filename, is_python=py) if func else []
    callers = calls.get(func, []) if func else []
    if not callers:
        if not param_map:
            return ""
        if origin == "assessment":
            return ""
        return f"the parameter {param_map[0][1]}"
    if not param_map:
        return ""
    for caller, arguments, keywords in callers:
        for index, pname in param_map:
            if pname in keywords:
                value = keywords[pname]
            elif index is not None and index < len(arguments):
                value = arguments[index]
            elif index is not None:
                return caller or f"the parameter {pname}"
            else:
                continue
            if _CONFIG.search(value):
                continue
            if _UNTRUSTED.search(value) or not _literal_args(value):
                return caller or f"the parameter {pname}"
    return ""


def _expand_locals(
    text: str,
    func: str,
    line_no: int,
    names: list[str],
    *,
    filename: str = "<source>",
) -> tuple[list[str], str]:
    """Propagate up to 2 hops of intra-procedural local assignments before ``line_no``."""

    tree = parse_python_ast(text, filename=filename)
    if tree is None:
        return names, ""
    scope_node: ast.AST = tree
    if func:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func:
                end = node.end_lineno or node.lineno
                if node.lineno <= line_no <= end:
                    scope_node = node
                    break
    assigns: dict[str, tuple[set[str], bool]] = {}
    for node in ast.walk(scope_node):
        if isinstance(node, ast.Assign):
            targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
            value = node.value
            lineno = node.lineno
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            targets = [node.target.id]
            value = node.value
            lineno = node.lineno
        else:
            continue
        if lineno >= line_no:
            continue
        try:
            rhs_text = ast.unparse(value)
        except Exception:
            rhs_text = ""
        if _CONFIG.search(rhs_text) and not _UNTRUSTED.search(rhs_text):
            continue
        rhs_tainted = bool(_UNTRUSTED.search(rhs_text))
        rhs_names = {
            sub.id
            for sub in ast.walk(value)
            if isinstance(sub, ast.Name)
            and sub.id not in _SINK_CALLEES
            and sub.id not in {"True", "False", "None"}
        }
        for target in targets:
            assigns[target] = (rhs_names, rhs_tainted)
    expanded = list(dict.fromkeys(names))
    seen = set(expanded)
    frontier = list(expanded)
    for _hop in range(2):
        nxt: list[str] = []
        for var in frontier:
            info = assigns.get(var)
            if info is None:
                continue
            rhs_names, rhs_tainted = info
            if rhs_tainted:
                return expanded, f"the local {var}"
            for dep in rhs_names:
                if dep not in seen:
                    seen.add(dep)
                    expanded.append(dep)
                    nxt.append(dep)
        if not nxt:
            break
        frontier = nxt
    return expanded, ""


def _line_identifiers(
    text: str,
    line_no: int,
    line: str,
    *,
    filename: str = "<source>",
    is_python: bool | None = None,
) -> list[str]:
    names = [item for group in _NAME.findall(line) for item in group if item]
    py = (filename.endswith(".py") or filename == "<source>") if is_python is None else is_python
    tree = parse_python_ast(text, filename=filename) if py else None
    if tree is None:
        return list(dict.fromkeys(names))
    for node in ast.walk(tree):
        start = getattr(node, "lineno", 0)
        end = getattr(node, "end_lineno", start)
        if not (start and start <= line_no <= end):
            continue
        if isinstance(node, ast.Call):
            for arg in [*node.args, *(kw.value for kw in node.keywords)]:
                for sub in ast.walk(arg):
                    if isinstance(sub, ast.Name) and sub.id not in _SINK_CALLEES and sub.id not in {"True", "False", "None"}:
                        names.append(sub.id)
        elif isinstance(node, ast.Compare):
            for part in [node.left, *node.comparators]:
                for sub in ast.walk(part):
                    if isinstance(sub, ast.Name) and sub.id not in _SINK_CALLEES and sub.id not in {"True", "False", "None"}:
                        names.append(sub.id)
    return [item for item in dict.fromkeys(names) if not _CONFIG.search(item)]


def _literal_args(value: str) -> bool:
    return re.fullmatch(r"""['\"].*['\"]|\d+|None|True|False""", value.strip()) is not None


def _param_specs(
    text: str,
    func: str,
    names: list[str],
    *,
    filename: str = "<source>",
    is_python: bool = True,
) -> list[tuple[int | None, str]]:
    tree = parse_python_ast(text, filename=filename) if is_python else None
    if tree is None:
        return []
    wanted = set(names)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) or node.name != func:
            continue
        positional = [*node.args.posonlyargs, *node.args.args]
        specs: list[tuple[int | None, str]] = [
            (index, arg.arg) for index, arg in enumerate(positional) if arg.arg in wanted
        ]
        for arg in node.args.kwonlyargs:
            if arg.arg in wanted:
                specs.append((None, arg.arg))
        if specs:
            return specs
    return []


def _param_indexes(text: str, func: str, names: list[str], *, filename: str = "<source>") -> list[int]:
    py = filename.endswith(".py") or filename == "<source>"
    return [idx for idx, _name in _param_specs(text, func, names, filename=filename, is_python=py) if idx is not None]


def _enclosing(text: str, line_no: int) -> str:
    func, _route = _enclosing_detail(text, line_no)
    return func


def _enclosing_detail(
    text: str,
    line_no: int,
    *,
    filename: str = "<source>",
    is_python: bool | None = None,
) -> tuple[str, bool]:
    py = (filename.endswith(".py") or filename == "<source>") if is_python is None else is_python
    tree = parse_python_ast(text, filename=filename) if py else None
    if tree is None:
        return "", False
    found = ""
    is_route = False
    best = 10**9

    class _Walk(ast.NodeVisitor):
        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self._take(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self._take(node)

        def _take(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
            nonlocal found, is_route, best
            end = node.end_lineno or node.lineno
            span = end - node.lineno
            if node.lineno <= line_no <= end and span < best:
                found = node.name
                is_route = any(_is_route_decorator(dec) for dec in node.decorator_list)
                best = span
            self.generic_visit(node)

    _Walk().visit(tree)
    return found, is_route


def _is_route_decorator(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    unparsed = ast.unparse(target)
    return _ROUTE_DEC.search(unparsed) is not None


def _python_paths(files: list[str], scope: ScopeResult | None) -> set[str]:
    found = {relative for relative in files if relative.endswith(".py")}
    if scope is not None:
        for item in scope.files:
            if item.language == "python":
                found.add(item.path)
    return found


def _sources(repo: Path, files: list[str], *, py_paths: set[str] | None = None) -> dict[str, str]:
    found: dict[str, str] = {}
    extra_py = py_paths or set()
    for relative in files:
        if not relative.endswith((".py", ".js", ".ts", ".tsx")) and relative not in extra_py:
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


def _calls(
    sources: dict[str, str],
    *,
    py_paths: set[str] | None = None,
) -> dict[str, list[tuple[str, list[str], dict[str, str]]]]:
    found: dict[str, list[tuple[str, list[str], dict[str, str]]]] = {}
    extra_py = py_paths or set()
    for relative, text in sources.items():
        if (not relative.endswith(".py") and relative not in extra_py) or "(" not in text:
            continue
        tree = parse_python_ast(text, filename=relative)
        if tree is None:
            continue

        class _Walk(ast.NodeVisitor):
            def __init__(self) -> None:
                self.stack: list[str] = []

            def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                self.stack.append(node.name)
                self.generic_visit(node)
                self.stack.pop()

            def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
                self.visit_FunctionDef(node)  # type: ignore[arg-type]

            def visit_Call(self, node: ast.Call) -> None:
                name = _callee(node.func)
                if name:
                    caller = self.stack[-1] if self.stack else "module"
                    kwargs = {
                        kw.arg: ast.unparse(kw.value)
                        for kw in node.keywords
                        if kw.arg is not None
                    }
                    found.setdefault(name, []).append(
                        (caller, [ast.unparse(arg) for arg in node.args], kwargs)
                    )
                self.generic_visit(node)

        _Walk().visit(tree)
    return found


def _callee(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _ops_sources(repo: Path, files: list[str]) -> str:
    chunks: list[str] = []
    for relative in files:
        name = relative.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if name in {"dockerfile", "containerfile", "procfile", "makefile", "pyproject.toml"} or "/.github/workflows/" in f"/{relative.replace(chr(92), '/')}":
            text = _read(repo, relative)
            if text:
                chunks.append(text)
    return "\n".join(chunks)


def _imported(sources: dict[str, str], name: str, *, ops_text: str = "") -> bool:
    roots = {item.lower() for item in import_roots_for(name) if item}
    if not roots:
        return False
    lowered_name = name.strip().lower()
    for text in sources.values():
        for match in _IMPORT.finditer(text):
            mod = match.group(1).split(".")[0].lower()
            if mod in roots:
                return True
        for match in _REQUIRE.finditer(text):
            raw_imp = (match.group(1) or match.group(2) or "").strip()
            if not raw_imp:
                continue
            if raw_imp.startswith("@"):
                parts = raw_imp.split("/")
                pkg = "/".join(parts[:2]).lower() if len(parts) >= 2 else raw_imp.lower()
            else:
                pkg = raw_imp.split("/")[0].lower()
            if pkg == lowered_name or pkg.replace("-", "_") in roots:
                return True
    if lowered_name in RUNTIME_RUNNERS and ops_text:
        pattern = re.compile(rf"\b{re.escape(lowered_name)}\b", re.IGNORECASE)
        if pattern.search(ops_text):
            return True
    return False
