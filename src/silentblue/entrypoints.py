"""Repository-wide inventory of the places an outside caller can reach.

Each framework adapter turns routes, URL tables, UI callbacks, and tools into
the same ``Entry`` shape. The access-control checks, reachability, and the
verifier all read this inventory, so a new framework only needs an adapter.
"""

from __future__ import annotations

import ast
import bisect
import re
from dataclasses import dataclass, field
from pathlib import Path

from silentblue.paths import is_reparse_point, is_within, parse_python_ast

JS_EXTS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")
_MAX_BYTES = 600_000

_PY_HINT = re.compile(
    r"fastapi|flask|django|rest_framework|gradio|streamlit|\bdash\b|starlette|quart|sanic|litestar|"
    r"chainlit|mcp|strawberry|graphene|socketio|nicegui|panel|@\w+\.(?:route|get|post|put|patch|delete|"
    r"websocket|api_route|callback|tool)\b|urlpatterns|def (?:lambda_)?handler\s*\(\s*event"
)
_JS_HINT = re.compile(
    r"express|fastify|koa|hono|restify|next/server|next/headers|next-auth|['\"]use server['\"]|socket\.io|"
    r"@apollo|graphql|modelcontextprotocol|\.(?:get|post|put|patch|delete)\s*\(\s*['\"`]/|exports\.handler|"
    r"export\s+(?:const|async function|function)\s+handler"
)
# Frameworks with routes this inventory does not read yet.
_UNSUPPORTED = (
    ("Spring", (".java", ".kt"), re.compile(r"@(?:Rest)?Controller\b|@(?:Get|Post|Request)Mapping")),
    ("ASP.NET", (".cs",), re.compile(r"\[ApiController\]|\[Http(?:Get|Post|Put|Delete)|Map(?:Get|Post)\s*\(")),
    ("Go web", (".go",), re.compile(r"gin-gonic|labstack/echo|go-chi|gofiber|gorilla/mux|http\.HandleFunc")),
    ("Rails", (".rb",), re.compile(r"ApplicationController|ActionController::")),
    ("Laravel", (".php",), re.compile(r"Route::(?:get|post|resource)|Illuminate\\Http")),
    ("Rust web", (".rs",), re.compile(r"axum::|actix_web|rocket::")),
    ("aiohttp", (".py",), re.compile(r"(?m)^\s*(?:from aiohttp import web|from aiohttp\.web import|import aiohttp\.web)")),
    ("NestJS", (".ts",), re.compile(r"from\s+['\"]@nestjs/common")),
    ("tRPC", (".ts", ".js"), re.compile(r"from\s+['\"]@trpc/server")),
)

_HTTP = {"get", "post", "put", "patch", "delete", "head", "options"}
_ROUTE_ATTRS = _HTTP | {"route", "api_route", "websocket", "websocket_route"}
_GRADIO_EVENTS = {
    "click", "submit", "change", "input", "select", "upload", "load", "release", "blur",
    "focus", "clear", "tick", "then", "success", "edit", "stop_recording", "stream", "like",
    "retry", "undo", "option_select", "key_up", "play", "unload", "apply",
}


@dataclass
class Stmt:
    """One logical statement. ``text`` is joined onto a single line."""

    line: int
    text: str


@dataclass(eq=False)
class Func:
    file: str
    name: str
    start: int
    end: int
    params: list[str] = field(default_factory=list)
    # param -> annotation and default text, used to spot injected dependencies
    param_meta: dict[str, str] = field(default_factory=dict)
    decorators: list[str] = field(default_factory=list)
    stmts: list[Stmt] = field(default_factory=list)
    owner: str = ""
    node: ast.AST | None = None
    body: str = ""
    calls: set[str] = field(default_factory=set)

    @property
    def key(self) -> tuple[str, int, str]:
        return (self.file, self.start, self.name)


@dataclass
class Ref:
    file: str
    line: int
    note: str = ""


@dataclass(eq=False)
class Entry:
    framework: str
    kind: str  # http, websocket, callback, page, tool, graphql, function
    label: str
    file: str
    line: int
    handler: Func
    method: str = ""
    route: str = ""
    # Declared guards outside the handler body: decorators, middleware, dependencies.
    guards: list[Ref] = field(default_factory=list)
    # Guard expressions whose meaning the checks still have to judge.
    guard_exprs: list[tuple[str, Ref]] = field(default_factory=list)
    inputs: list[str] = field(default_factory=list)
    # A guard that only covers part of the app, such as middleware on one prefix.
    partial_guard: Ref | None = None
    app: str = ""


@dataclass(eq=False)
class Source:
    path: str
    text: str
    lines: list[str]
    lang: str
    tree: ast.Module | None = None
    funcs: list[Func] = field(default_factory=list)
    imports: dict[str, str] = field(default_factory=dict)
    consts: dict[str, str] = field(default_factory=dict)
    classes: dict[str, ast.ClassDef] = field(default_factory=dict)
    code: str = ""  # JS text with comments blanked


class Inventory:
    def __init__(self) -> None:
        self.sources: dict[str, Source] = {}
        self.entries: list[Entry] = []
        self.by_name: dict[str, list[Func]] = {}
        self.unsupported: dict[str, str] = {}

    def add_func(self, func: Func) -> None:
        self.sources[func.file].funcs.append(func)
        self.by_name.setdefault(func.name, []).append(func)

    def resolve(self, name: str, file: str, owner: str = "") -> Func | None:
        """Find the function a call or reference names."""

        name = name.strip()
        if not name:
            return None
        parts = [p for p in re.split(r"\??\.", name) if p]
        if not parts:
            return None
        short = parts[-1]
        found = self.by_name.get(short)
        if not found:
            return None
        local = [f for f in found if f.file == file]
        if len(parts) == 1:
            if local:
                return local[0]
        else:
            head = parts[0]
            if head in {"self", "cls", "this"}:
                if len(parts) == 2:
                    same = [f for f in local if f.owner == owner] or local
                    return same[0] if same else None
                head = parts[1]
            src = self.sources.get(file)
            target = src.imports.get(head, "") if src else ""
            if target:
                hit = [f for f in found if f.file == target]
                if hit:
                    return hit[0]
            stem = [f for f in found if Path(f.file).stem == head or Path(f.file).stem == parts[-2]]
            if stem:
                return stem[0]
            if len(found) == 1 and len(short) > 4 and (found[0].owner or target):
                return found[0]
            return None
        src = self.sources.get(file)
        target = src.imports.get(short, "") if src else ""
        if target:
            hit = [f for f in found if f.file == target]
            if hit:
                return hit[0]
        if len(found) == 1:
            return found[0]
        folder = file.rsplit("/", 1)[0] if "/" in file else ""
        near = [f for f in found if (f.file.rsplit("/", 1)[0] if "/" in f.file else "") == folder]
        return near[0] if len(near) == 1 else None

    def resolve_all(self, name: str, file: str, owner: str = "") -> list[Func]:
        """Return every plausible callee when one method name has several implementations."""

        found = self.resolve(name, file, owner)
        if found is not None:
            return [found]
        short = name.strip().rsplit(".", 1)[-1]
        matches = self.by_name.get(short) or []
        if 1 < len(matches) <= 8:
            return list(matches)
        return []

    def line(self, file: str, number: int) -> str:
        src = self.sources.get(file)
        if src is None or not 1 <= number <= len(src.lines):
            return ""
        return src.lines[number - 1]

    def enclosing(self, file: str, line: int) -> Func | None:
        src = self.sources.get(file)
        if src is None:
            return None
        best: Func | None = None
        for func in src.funcs:
            if func.start <= line <= func.end and (best is None or func.end - func.start < best.end - best.start):
                best = func
        return best


def read_sources(repo: Path, paths: list[str]) -> dict[str, str]:
    root = repo.resolve()
    wanted = (".py", *JS_EXTS, ".java", ".kt", ".cs", ".go", ".rb", ".php", ".rs")
    out: dict[str, str] = {}
    for rel in paths:
        rel = rel.replace("\\", "/")
        if not rel.endswith(wanted):
            continue
        target = root / rel
        try:
            if is_reparse_point(target) or not is_within(root, target):
                continue
            raw = target.read_bytes()
        except OSError:
            continue
        if len(raw) > _MAX_BYTES or b"\0" in raw[:4096]:
            continue
        out[rel] = raw.decode("utf-8", errors="replace")
    return out


def build_inventory(texts: dict[str, str]) -> Inventory:
    inv = Inventory()
    py_live = any(p.endswith(".py") and _PY_HINT.search(t) for p, t in texts.items())
    js_live = any(
        p.endswith(JS_EXTS) and (_JS_HINT.search(t) or _next_kind(p)) for p, t in texts.items()
    )
    for path, text in sorted(texts.items()):
        for name, exts, pattern in _UNSUPPORTED:
            if name not in inv.unsupported and path.endswith(exts) and pattern.search(text):
                inv.unsupported[name] = path
        if path.endswith(".py") and py_live:
            try:
                tree = parse_python_ast(text, filename=path)
            except (RecursionError, MemoryError):
                tree = None
            if tree is not None:
                inv.sources[path] = Source(path, text, text.splitlines(), "py", tree=tree)
        elif path.endswith(JS_EXTS) and js_live:
            if text and len(text) / (text.count("\n") + 1) > 400:
                continue  # minified bundle
            inv.sources[path] = Source(path, text, text.splitlines(), "js", code=_strip_js_comments(text))
    for src in inv.sources.values():
        try:
            if src.lang == "py":
                _index_python(inv, src)
            else:
                _index_js(inv, src)
        except RecursionError:
            continue
    _python_entries(inv)
    _js_entries(inv)
    seen: set[tuple] = set()
    unique: list[Entry] = []
    for entry in inv.entries:
        key = (entry.handler.key, entry.label)
        if key not in seen:
            seen.add(key)
            unique.append(entry)
    inv.entries = unique
    return inv


# ---------------------------------------------------------------- Python


def _u(node: ast.AST | None) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except (RecursionError, ValueError, AttributeError):
        return ""


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Call):
        node = node.func
    return _u(node) if isinstance(node, (ast.Name, ast.Attribute)) else ""


def _kw(call: ast.Call, name: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _str(node: ast.AST | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _py_module(inv: Inventory, src: Source, module: str, level: int) -> str:
    parts = [p for p in module.split(".") if p]
    folder = src.path.split("/")[:-1]
    if level:
        base = folder[: len(folder) - (level - 1)] if level > 1 else folder
        roots = [base]
    else:
        roots = [folder[:i] for i in range(len(folder), -1, -1)]
    for root in roots:
        stem = "/".join([*root, *parts])
        for cand in (f"{stem}.py", f"{stem}/__init__.py"):
            if cand in inv.sources:
                return cand
    return ""


def _py_stmts(body: list[ast.stmt]) -> tuple[list[Stmt], set[str]]:
    stmts: list[Stmt] = []
    calls: set[str] = set()

    def emit(line: int, text: str, node: ast.AST | None) -> None:
        if text:
            stmts.append(Stmt(line, " ".join(text.split())))
        if node is not None:
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call):
                    name = _call_name(sub)
                    if name:
                        calls.add(name)

    def walk(items: list[ast.stmt]) -> None:
        for item in items:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(item, ast.Expr) and _str(item.value) is not None:
                continue
            if isinstance(item, ast.If):
                emit(item.lineno, f"if {_u(item.test)}:", item.test)
                walk(item.body)
                if item.orelse:
                    stmts.append(Stmt(item.orelse[0].lineno, "else:"))
                    walk(item.orelse)
            elif isinstance(item, (ast.For, ast.AsyncFor)):
                emit(item.lineno, f"for {_u(item.target)} in {_u(item.iter)}:", item.iter)
                walk(item.body)
                walk(item.orelse)
            elif isinstance(item, ast.While):
                emit(item.lineno, f"while {_u(item.test)}:", item.test)
                walk(item.body)
            elif isinstance(item, (ast.With, ast.AsyncWith)):
                for w in item.items:
                    target = f"{_u(w.optional_vars)} = " if w.optional_vars is not None else ""
                    emit(item.lineno, f"{target}{_u(w.context_expr)}", w.context_expr)
                walk(item.body)
            elif isinstance(item, ast.Try) or type(item).__name__ == "TryStar":
                walk(item.body)
                for handler in item.handlers:
                    stmts.append(Stmt(handler.lineno, f"except {_u(handler.type)}:"))
                    walk(handler.body)
                walk(item.orelse)
                walk(item.finalbody)
            elif isinstance(item, ast.Match):
                emit(item.lineno, f"match {_u(item.subject)}:", item.subject)
                for case in item.cases:
                    walk(case.body)
            else:
                emit(item.lineno, _u(item), item)

    walk(body)
    return stmts, calls


def _index_python(inv: Inventory, src: Source) -> None:
    assert src.tree is not None
    for node in ast.walk(src.tree):
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            base = _py_module(inv, src, mod, node.level) if mod else ""
            for alias in node.names:
                sub = _py_module(inv, src, f"{mod}.{alias.name}" if mod else alias.name, node.level)
                if sub or base:
                    src.imports[alias.asname or alias.name] = sub or base
        elif isinstance(node, ast.Import):
            for alias in node.names:
                hit = _py_module(inv, src, alias.name, 0)
                if hit:
                    src.imports[alias.asname or alias.name.split(".")[0]] = hit
    for node in src.tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            src.consts[node.targets[0].id] = _u(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            src.consts[node.target.id] = _u(node.value)

    def visit(body: list[ast.stmt], owner: str) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                src.classes[node.name] = node
                visit(node.body, node.name)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = node.args
                positional = [*args.posonlyargs, *args.args]
                defaults: list[ast.expr | None] = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
                pairs = [*zip(positional, defaults), *zip(args.kwonlyargs, args.kw_defaults)]
                params = [a.arg for a, _ in pairs if a.arg not in {"self", "cls"}]
                meta = {a.arg: f"{_u(a.annotation)} = {_u(d)}" for a, d in pairs}
                stmts, calls = _py_stmts(node.body)
                start = min([node.lineno, *[d.lineno for d in node.decorator_list]])
                end = node.end_lineno or node.lineno
                inv.add_func(
                    Func(
                        src.path, node.name, start, end, params, meta,
                        [_u(d) for d in node.decorator_list], stmts, owner, node,
                        "\n".join(s.text for s in stmts), calls,
                    )
                )
                visit(node.body, owner)
            else:
                for attr in ("body", "orelse", "finalbody"):
                    inner = getattr(node, attr, None)
                    if isinstance(inner, list) and inner and isinstance(inner[0], ast.stmt):
                        visit(inner, owner)

    visit(src.tree.body, "")


def _framework(text: str) -> str:
    for name, pattern in (
        ("fastapi", r"\bfastapi\b|FastAPI\(|APIRouter\("),
        ("flask", r"\bflask\b|Flask\(|Blueprint\("),
        ("django", r"\bdjango\b|rest_framework"),
        ("starlette", r"starlette"),
        ("quart", r"\bquart\b"),
        ("sanic", r"\bsanic\b"),
        ("litestar", r"litestar"),
    ):
        if re.search(pattern, text):
            return name
    return "python-web"


def _is_injected(meta: str) -> bool:
    return bool(re.search(r"\b(?:Depends|Security)\s*\(", meta))


def _dep_exprs(text: str) -> list[str]:
    return re.findall(r"\b(?:Depends|Security)\s*\(\s*([\w.]+(?:\([^)]*\))?)", text)


def _expand_alias(inv: Inventory, src: Source, meta: str) -> str:
    """Resolve ``user: CurrentUser`` aliases declared with Annotated[..., Depends(...)]."""

    alias = meta.split("=")[0].strip()
    if not alias.isidentifier():
        return meta
    home = inv.sources.get(src.imports.get(alias, ""), src)
    value = home.consts.get(alias, "")
    return f"{meta} {value}" if _is_injected(value) else meta


def _python_entries(inv: Inventory) -> None:
    py = [s for s in inv.sources.values() if s.lang == "py"]
    if not py:
        return
    # Guards attached to an app or router object: (file, name) -> guards.
    obj_guards: dict[tuple[str, str], list[tuple[str, Ref]]] = {}
    mounts: list[tuple[tuple[str, str], tuple[str, str], str]] = []
    prefixes: dict[tuple[str, str], str] = {}
    global_guards: list[tuple[str, Ref]] = []
    scoped: list[tuple[str, str, Ref]] = []  # (prefix, expr, ref) for path-limited middleware

    def obj_key(src: Source, expr: str) -> tuple[str, str]:
        parts = expr.split(".")
        if parts[0] in src.imports:
            home = src.imports[parts[0]]
            return (home, parts[-1])
        return (src.path, parts[-1])

    for src in py:
        assert src.tree is not None
        for node in ast.walk(src.tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and node.targets:
                target = _u(node.targets[0])
                maker = _call_name(node.value).rsplit(".", 1)[-1]
                if maker in {"FastAPI", "APIRouter", "Flask", "Blueprint", "Starlette", "Quart", "Sanic"}:
                    key = (src.path, target)
                    prefixes[key] = _str(_kw(node.value, "prefix")) or _str(_kw(node.value, "url_prefix")) or ""
                    deps = _kw(node.value, "dependencies")
                    for dep in _dep_exprs(_u(deps)):
                        obj_guards.setdefault(key, []).append((dep, Ref(src.path, node.lineno, f"dependency {dep}")))
            if isinstance(node, ast.Call):
                name = _call_name(node)
                attr = name.rsplit(".", 1)[-1]
                recv = name.rsplit(".", 1)[0] if "." in name else ""
                if attr in {"include_router", "register_blueprint", "mount"} and recv:
                    child = node.args[1] if attr == "mount" and len(node.args) > 1 else (node.args[0] if node.args else None)
                    if child is not None:
                        ckey = obj_key(src, _u(child))
                        prefix = _str(_kw(node, "prefix")) or _str(_kw(node, "url_prefix")) or (
                            _str(node.args[0]) if attr == "mount" else ""
                        ) or ""
                        mounts.append(((src.path, recv), ckey, prefix))
                        for dep in _dep_exprs(_u(_kw(node, "dependencies"))):
                            obj_guards.setdefault(ckey, []).append((dep, Ref(src.path, node.lineno, f"dependency {dep}")))
                if attr == "add_middleware" and node.args:
                    expr = _u(node.args[0])
                    obj_guards.setdefault((src.path, recv), []).append((expr, Ref(src.path, node.lineno, f"middleware {expr}")))
                if attr == "before_request" and node.args:
                    expr = _u(node.args[0])
                    obj_guards.setdefault((src.path, recv), []).append((expr, Ref(src.path, node.lineno, f"before_request {expr}")))
                if attr == "requires_authorization" or (attr in {"BasicAuth", "OIDCAuth", "OAuth", "PlotlyAuth"} and "dash_auth" in src.text):
                    global_guards.append(("require_auth", Ref(src.path, node.lineno, "dash-auth")))
        for func in src.funcs:
            for dec in func.decorators:
                m = re.match(r"([\w.]+)\.(middleware|before_request|before_app_request)\b", dec)
                if not m:
                    continue
                ref = Ref(src.path, func.start, f"middleware {func.name}")
                expr = f"@mw:{func.name}"
                limit = re.search(r"if\s+(?:[\w.]*path)\.startswith\(\s*['\"]([^'\"]+)['\"]", func.body)
                if limit and _looks_like_gate(func.body):
                    scoped.append((limit.group(1), expr, ref))
                    continue
                if m.group(2) == "before_app_request":
                    global_guards.append((expr, ref))
                else:
                    obj_guards.setdefault((src.path, m.group(1)), []).append((expr, ref))
        for number, line in enumerate(src.lines, 1):
            if "LoginRequiredMiddleware" in line and "import" not in line:
                global_guards.append(("django:login_required", Ref(src.path, number, "LoginRequiredMiddleware")))
        m = re.search(r"DEFAULT_PERMISSION_CLASSES['\"]\s*:\s*[\[(]([^\])]*)", src.text)
        if m and "IsAuthenticated" in m.group(1):
            global_guards.append(("drf:IsAuthenticated", Ref(src.path, src.text.count("\n", 0, m.start()) + 1, "DRF default IsAuthenticated")))

    for _ in range(3):
        for parent, child, prefix in mounts:
            inherited = obj_guards.get(parent, [])
            have = obj_guards.setdefault(child, [])
            for g in inherited:
                if g not in have:
                    have.append(g)
    full_prefix = dict(prefixes)
    for parent, child, prefix in mounts:
        full_prefix[child] = (prefixes.get(parent, "") + prefix + prefixes.get(child, ""))

    def attach(entry: Entry, src: Source, recv: str = "") -> None:
        func = entry.handler
        for dec in func.decorators:
            entry.guard_exprs.append((dec, Ref(func.file, func.start, f"@{dec}")))
            for dep in _dep_exprs(dec):
                entry.guard_exprs.append((dep, Ref(func.file, func.start, f"dependency {dep}")))
        home = inv.sources[func.file]
        for param in func.params:
            meta = _expand_alias(inv, home, func.param_meta.get(param, ""))
            if _is_injected(meta):
                func.param_meta[param] = meta
                for dep in _dep_exprs(meta):
                    entry.guard_exprs.append((f"@dep:{param}:{dep}", Ref(func.file, func.start, f"dependency {dep}")))
            elif param not in {"request", "req", "websocket", "ws", "background_tasks", "response", "info", "ctx", "context"}:
                entry.inputs.append(param)
        if recv:
            entry.guard_exprs.extend(obj_guards.get((src.path, recv), []))
        for expr, ref in global_guards:
            if expr.startswith("django:") and entry.framework != "django":
                continue
            if expr.startswith("drf:") and (entry.framework != "django" or not _is_drf(inv, func)):
                continue
            if ref.note == "dash-auth" and entry.framework != "dash":
                continue
            entry.guard_exprs.append((expr.split(":", 1)[1] if expr.startswith(("django:", "drf:")) else expr, ref))
        for prefix, expr, ref in scoped:
            if entry.route.startswith(prefix):
                entry.guard_exprs.append((expr, ref))
            else:
                entry.partial_guard = ref
        inv.entries.append(entry)

    for src in py:
        assert src.tree is not None
        fw = _framework(src.text)
        text = src.text
        gradio = re.search(r"^\s*(?:import gradio|from gradio)", text, re.M) is not None
        dash = re.search(r"^\s*(?:import dash|from dash)", text, re.M) is not None
        mcp = re.search(r"\bmcp\b|FastMCP", text) is not None
        for func in src.funcs:
            node = func.node
            assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            for dec in node.decorator_list:
                name = _call_name(dec)
                if "." not in name and not (name == "callback" and dash):
                    continue
                recv, _, attr = name.rpartition(".")
                args = dec.args if isinstance(dec, ast.Call) else []
                route = _str(args[0]) if args else (_str(_kw(dec, "path")) or _str(_kw(dec, "rule")) if isinstance(dec, ast.Call) else None)
                if attr in _ROUTE_ATTRS and recv and (route is not None or (attr in {"route", "api_route", "websocket"} and args)):
                    if recv in {"mock", "patch", "pytest", "responses", "respx", "httpretty"}:
                        continue
                    route = full_prefix.get((src.path, recv), "") + (route or "")
                    method = attr.upper() if attr in _HTTP else "GET"
                    if isinstance(dec, ast.Call) and _kw(dec, "methods") is not None:
                        methods = re.findall(r"['\"](\w+)['\"]", _u(_kw(dec, "methods")))
                        method = "/".join(m.upper() for m in methods) or method
                    kind = "websocket" if attr.startswith("websocket") else "http"
                    label = f"{'WS' if kind == 'websocket' else method} {route or '/'}"
                    attach(Entry(fw, kind, label, src.path, dec.lineno, func, method, route, app=recv), src, recv)
                elif attr == "callback" and dash:
                    attach(Entry("dash", "callback", f"Dash callback {func.name}", src.path, dec.lineno, func, "CALLBACK"), src)
                elif attr == "tool" and mcp:
                    attach(Entry("mcp", "tool", f"MCP tool {func.name}", src.path, dec.lineno, func, "TOOL"), src)
                elif attr in {"on_message", "on_chat_start", "action_callback", "on_audio_chunk"} and "chainlit" in text:
                    attach(Entry("chainlit", "callback", f"Chainlit {attr} {func.name}", src.path, dec.lineno, func, "CALLBACK"), src)
                elif attr in {"on", "event"} and "socketio" in text:
                    attach(Entry("socketio", "websocket", f"socket event {route or func.name}", src.path, dec.lineno, func, "WS"), src)
                elif attr in {"field", "mutation", "subscription"} and "strawberry" in text:
                    attach(Entry("graphql", "graphql", f"GraphQL {func.name}", src.path, dec.lineno, func, attr.upper()), src)
                elif gradio and attr in _GRADIO_EVENTS and recv:
                    attach(Entry("gradio", "callback", f"Gradio {recv}.{attr} -> {func.name}", src.path, dec.lineno, func, "CALLBACK"), src)
            if func.name in {"lambda_handler", "handler"} and func.params[:2] == ["event", "context"]:
                attach(Entry("serverless", "function", f"function {func.name}", src.path, func.start, func, "ANY"), src)
            if func.owner and "graphene" in text and (func.name.startswith("resolve_") or func.name == "mutate"):
                attach(Entry("graphql", "graphql", f"GraphQL {func.owner}.{func.name}", src.path, func.start, func, "QUERY"), src)
                func_inputs = inv.entries[-1].inputs
                inv.entries[-1].inputs = [p for p in func_inputs if p not in {"root", "parent", "info"}]

        for node in ast.walk(src.tree):
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node)
            recv, _, attr = name.rpartition(".")
            if gradio and (attr in _GRADIO_EVENTS or attr in {"Interface", "ChatInterface", "TabbedInterface", "api", "on"}):
                target = _kw(node, "fn")
                if target is None and node.args and attr not in {"on", "api", "TabbedInterface"}:
                    target = node.args[0]
                if attr == "on" and len(node.args) > 1 and target is None:
                    target = node.args[1]
                func = _py_target(inv, src, target, node.lineno)
                if func is not None:
                    label = f"Gradio {recv + '.' if recv else ''}{attr} -> {func.name}"
                    attach(Entry("gradio", "callback", label, src.path, node.lineno, func, "CALLBACK"), src)
            elif attr == "add_url_rule" and len(node.args) >= 1:
                target = _kw(node, "view_func") or (node.args[2] if len(node.args) > 2 else None)
                func = _py_target(inv, src, target, node.lineno)
                if func is not None:
                    route = _str(node.args[0]) or ""
                    attach(Entry(fw, "http", f"ANY {route}", src.path, node.lineno, func, "ANY", route), src, recv)
            elif attr == "add_api_route" and len(node.args) >= 2:
                func = _py_target(inv, src, node.args[1], node.lineno)
                if func is not None:
                    route = _str(node.args[0]) or ""
                    attach(Entry(fw, "http", f"ANY {route}", src.path, node.lineno, func, "ANY", route), src, recv)
            elif attr in {"path", "re_path", "url"} and len(node.args) >= 2 and _str(node.args[0]) is not None and (
                "django" in text or "urlpatterns" in text
            ):
                route = "/" + (_str(node.args[0]) or "").lstrip("^/")
                view = node.args[1]
                wrappers: list[tuple[str, Ref]] = []
                while isinstance(view, ast.Call) and view.args and not _call_name(view).endswith("as_view"):
                    wrappers.append((_call_name(view), Ref(src.path, node.lineno, f"{_call_name(view)}(...)")))
                    view = view.args[0]
                for func, extra, method in _django_views(inv, src, view):
                    entry = Entry("django", "http", f"{method} {route}", src.path, node.lineno, func, method, route)
                    entry.guard_exprs.extend([*wrappers, *extra])
                    attach(entry, src)
            elif attr == "register" and len(node.args) >= 2 and "rest_framework" in text and _str(node.args[0]):
                route = "/" + (_str(node.args[0]) or "").strip("/")
                for func, extra, method in _django_class(inv, src, _u(node.args[1])):
                    entry = Entry("django", "http", f"{method} {route}", src.path, node.lineno, func, method, route)
                    entry.guard_exprs.extend(extra)
                    attach(entry, src)

        if re.search(r"^\s*(?:import streamlit|from streamlit)", text, re.M):
            _streamlit_entry(inv, src, attach)

    _gradio_guards(inv, py, obj_guards, scoped)
    if any("password_auth_callback" in s.text or "header_auth_callback" in s.text or "oauth_callback" in s.text for s in py):
        for entry in inv.entries:
            if entry.framework == "chainlit":
                entry.guards.append(Ref(entry.file, entry.line, "Chainlit auth callback"))


def _looks_like_gate(body: str) -> bool:
    return bool(re.search(r"\b40[13]\b|UNAUTHORIZED|FORBIDDEN|HTTP_401|HTTP_403|Unauthorized|Forbidden|redirect", body)) and bool(
        re.search(r"(?i)auth|token|session|user|jwt|api[_-]?key|login|cookie", body)
    )


def _py_target(inv: Inventory, src: Source, target: ast.expr | None, line: int) -> Func | None:
    if target is None:
        return None
    if isinstance(target, ast.Call) and _call_name(target).endswith("partial") and target.args:
        target = target.args[0]
    if isinstance(target, ast.Lambda):
        text = " ".join(_u(target.body).split())
        params = [a.arg for a in target.args.args]
        calls = {_call_name(s) for s in ast.walk(target.body) if isinstance(s, ast.Call)} - {""}
        return Func(src.path, f"lambda@{line}", target.lineno, target.end_lineno or target.lineno, params,
                    stmts=[Stmt(target.lineno, f"return {text}")], body=f"return {text}", calls=calls)
    if isinstance(target, (ast.Name, ast.Attribute)):
        return inv.resolve(_u(target), src.path)
    return None


def _is_drf(inv: Inventory, func: Func) -> bool:
    src = inv.sources[func.file]
    return "rest_framework" in src.text or any("api_view" in d for d in func.decorators)


def _django_views(inv: Inventory, src: Source, view: ast.expr):
    if isinstance(view, ast.Call):
        name = _call_name(view)
        if name.endswith(".as_view"):
            return _django_class(inv, src, name[: -len(".as_view")])
        return []
    if isinstance(view, (ast.Name, ast.Attribute)):
        func = inv.resolve(_u(view), src.path)
        if func is not None:
            return [(func, [], "ANY")]
    return []


_DJANGO_METHODS = {"get", "post", "put", "patch", "delete", "list", "retrieve", "create", "update", "partial_update", "destroy"}


def _django_class(inv: Inventory, src: Source, dotted: str):
    parts = dotted.split(".")
    cname = parts[-1]
    home = inv.sources.get(src.imports.get(parts[0], ""), src)
    cls = home.classes.get(cname)
    if cls is None:
        hits = [s for s in inv.sources.values() if cname in s.classes]
        if len(hits) != 1:
            return []
        home, cls = hits[0], hits[0].classes[cname]
    bases = " ".join(_u(b) for b in cls.bases)
    extra: list[tuple[str, Ref]] = []
    for base in cls.bases:
        extra.append((_u(base), Ref(home.path, cls.lineno, f"{_u(base)} mixin")))
    attrs: dict[str, ast.Assign] = {}
    for item in cls.body:
        if isinstance(item, ast.Assign) and isinstance(item.targets[0], ast.Name):
            attrs[item.targets[0].id] = item
    if "permission_classes" in attrs:
        a = attrs["permission_classes"]
        extra.append((f"@perm:{_u(a.value)}", Ref(home.path, a.lineno, f"permission_classes = {_u(a.value)}")))
    methods = {f.name: f for f in home.funcs if f.owner == cname}
    if "dispatch" in methods:
        extra.append((f"@mw:dispatch@{cname}", Ref(home.path, methods["dispatch"].start, "dispatch")))
    out = []
    for mname, func in methods.items():
        if mname in _DJANGO_METHODS or any(d.startswith("action") for d in func.decorators):
            out.append((func, extra, mname.upper()))
    generic = re.search(r"ViewSet|DetailView|UpdateView|DeleteView|Retrieve|Destroy|UpdateAPIView", bases)
    if generic and not any(m in methods for m in ("retrieve", "get", "get_object")):
        qs = methods.get("get_queryset")
        anchor = attrs.get("queryset") or attrs.get("model")
        if qs is not None or anchor is not None:
            line = qs.start if qs is not None else anchor.lineno
            body = qs.body if qs is not None else _u(anchor.value)
            model = re.search(r"(\w+)\.objects", body)
            mname = model.group(1) if model else (_u(anchor.value) if anchor is not None else "Model")
            stmts = list(qs.stmts) if qs is not None else []
            stmts.append(Stmt(line, f"return {mname}.objects.get(pk=pk)"))
            func = Func(home.path, f"{cname}.retrieve", line, qs.end if qs is not None else line, ["pk"],
                        stmts=stmts, owner=cname, body="\n".join(s.text for s in stmts))
            out.append((func, extra, "GET"))
    return out


def _streamlit_entry(inv: Inventory, src: Source, attach) -> None:
    assert src.tree is not None
    stmts, calls = _py_stmts(src.tree.body)
    widgets = re.compile(r"\bst\.(?:sidebar\.)?(?:text_input|text_area|number_input|chat_input|selectbox|multiselect|file_uploader|button|data_editor)\b")
    if not any(widgets.search(s.text) for s in stmts) and not any(widgets.search(f.body) for f in src.funcs):
        return
    # The page runs top to bottom, so inline the functions it calls at module level.
    flat: list[Stmt] = []
    params: list[str] = []
    for s in stmts:
        m = re.match(r"(\w+)\s*=\s*(.+)", s.text)
        if m and widgets.search(m.group(2)):
            params.append(m.group(1))
        flat.append(s)
        for called in re.findall(r"\b(\w+)\(", s.text):
            func = next((f for f in src.funcs if f.name == called), None)
            if func is not None:
                for inner in func.stmts:
                    mm = re.match(r"(\w+)\s*=\s*(.+)", inner.text)
                    if mm and widgets.search(mm.group(2)):
                        params.append(mm.group(1))
                    flat.append(inner)
                    calls |= func.calls
    first = next((s.line for s in flat if widgets.search(s.text)), 1)
    page = Func(src.path, f"page {Path(src.path).stem}", 1, max(1, len(src.lines)), params,
                stmts=flat, body="\n".join(s.text for s in flat), calls=calls)
    attach(Entry("streamlit", "page", f"Streamlit page {src.path}", src.path, first, page, "PAGE"), src)


def _gradio_guards(inv: Inventory, py: list[Source], obj_guards, scoped) -> None:
    entries = [e for e in inv.entries if e.framework == "gradio"]
    if not entries:
        return
    guards: dict[str, list[Ref]] = {}
    anywhere: list[Ref] = []
    partial: Ref | None = None
    for src in py:
        assert src.tree is not None
        for node in ast.walk(src.tree):
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node)
            recv, _, attr = name.rpartition(".")
            found: list[Ref] = []
            home = src.path
            if attr == "launch" and "gradio" in src.text:
                for key in ("auth", "auth_dependency"):
                    val = _kw(node, key)
                    if val is not None and _u(val) not in {"None", "False"}:
                        found.append(Ref(src.path, node.lineno, f"launch({key}=...)"))
            elif attr == "mount_gradio_app":
                val = _kw(node, "auth_dependency")
                if val is not None and _u(val) != "None":
                    found.append(Ref(src.path, node.lineno, "mount_gradio_app(auth_dependency=...)"))
                blocks = node.args[1] if len(node.args) > 1 else _kw(node, "blocks")
                head = _u(blocks).split(".")[0]
                home = src.imports.get(head, src.path)
                host = _u(node.args[0]) if node.args else _u(_kw(node, "app"))
                for expr, ref in obj_guards.get((src.path, host), []):
                    if expr.startswith("@mw:"):
                        mw = inv.resolve(expr[4:], ref.file)
                        if mw is not None and _looks_like_gate(mw.body):
                            found.append(ref)
                    elif re.search(r"(?i)auth|login|jwt|session(?!middleware)", expr) and "SessionMiddleware" not in expr:
                        found.append(ref)
                prefix = _str(_kw(node, "path")) or (_str(node.args[2]) if len(node.args) > 2 else "") or ""
                for limit, expr, ref in scoped:
                    if prefix.startswith(limit):
                        found.append(ref)
                    else:
                        partial = ref
            if found:
                guards.setdefault(home, []).extend(found)
                anywhere.extend(found)
    for entry in entries:
        if entry.file in guards:
            entry.guards.extend(guards[entry.file])
        elif anywhere and _imports_any(inv, guards, entry.file):
            entry.guards.extend(anywhere)
        if not entry.guards and partial is not None:
            entry.partial_guard = partial


def _imports_any(inv: Inventory, guards: dict[str, list[Ref]], file: str) -> bool:
    for home in guards:
        src = inv.sources.get(home)
        if src is not None and file in src.imports.values():
            return True
    return False


# ------------------------------------------------------------ JavaScript


def _strip_js_comments(text: str) -> str:
    """Blank comments while keeping offsets and line numbers."""

    out = list(text)
    i, n = 0, len(text)
    quote = ""
    while i < n:
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote or (c == "\n" and quote != "`"):
                quote = ""
        elif c in "'\"`":
            quote = c
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
            out[i:j] = " " * (j - i)
            i = j
            continue
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out[i:j] = ["\n" if ch == "\n" else " " for ch in text[i:j]]
            i = j
            continue
        i += 1
    return "".join(out)


def _close(code: str, start: int, limit: int = 60_000) -> int:
    """Index of the bracket closing the one at ``start``, or -1."""

    pairs = {"(": ")", "{": "}", "[": "]"}
    stack = [pairs[code[start]]]
    quote = ""
    i = start + 1
    end = min(len(code), start + limit)
    while i < end:
        c = code[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote or (c == "\n" and quote != "`"):
                quote = ""
        elif c in "'\"`":
            quote = c
        elif c in pairs:
            stack.append(pairs[c])
        elif c == stack[-1]:
            stack.pop()
            if not stack:
                return i
        i += 1
    return -1


def _split_args(text: str) -> list[tuple[int, str]]:
    """Top-level comma split, returning (offset, text)."""

    parts: list[tuple[int, str]] = []
    depth, quote, begin, i = 0, "", 0, 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c in "'\"`":
            quote = c
        elif c in "({[":
            depth += 1
        elif c in ")}]":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append((begin, text[begin:i]))
            begin = i + 1
        i += 1
    if text[begin:].strip():
        parts.append((begin, text[begin:]))
    return parts


class _Lines:
    def __init__(self, text: str) -> None:
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def at(self, offset: int) -> int:
        return bisect.bisect_right(self.starts, offset)


def _js_stmts(body: str, first: int) -> list[Stmt]:
    stmts: list[Stmt] = []
    buf: list[str] = []
    begin, depth = first, 0
    for offset, raw in enumerate(body.split("\n")):
        line = raw.strip()
        if not line:
            continue
        if not buf:
            begin = first + offset
        buf.append(line)
        depth += line.count("(") + line.count("[") - line.count(")") - line.count("]")
        joined = " ".join(buf)
        # Keep object literals passed to a call together; split plain blocks.
        open_obj = joined.count("{") - joined.count("}")
        if len(buf) < 40 and (depth > 0 or (open_obj > 0 and re.match(r"(?:const|let|var|return)\b.*[={(]\s*$", joined))):
            continue
        stmts.append(Stmt(begin, joined))
        buf, depth = [], 0
    if buf:
        stmts.append(Stmt(begin, " ".join(buf)))
    return stmts


def _js_params(text: str) -> list[str]:
    names: list[str] = []
    for _, part in _split_args(text):
        part = part.strip()
        if part.startswith("{"):
            inner = part[1 : part.find("}")] if "}" in part else part[1:]
            for _, item in _split_args(inner):
                ident = re.findall(r"[A-Za-z_$][\w$]*", item.split("=")[0])
                if ident:
                    names.append(ident[-1])
            continue
        m = re.match(r"(?:\.\.\.)?([A-Za-z_$][\w$]*)", part)
        if m:
            names.append(m.group(1))
    return names


_JS_CALL = re.compile(r"([A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*)\s*(?:<[^<>()]*>)?\(")


def _js_func(src: Source, lines: _Lines, name: str, head: int, params: str, b0: int, b1: int, owner: str = "") -> Func:
    body = src.code[b0:b1]
    stmts = _js_stmts(body, lines.at(b0))
    text = "\n".join(s.text for s in stmts)
    return Func(src.path, name, lines.at(head), lines.at(b1), _js_params(params), stmts=stmts, owner=owner,
                body=text, calls={c.replace("?.", ".") for c in _JS_CALL.findall(text)})


_JS_FN = re.compile(r"\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\(")
_JS_ARROW = re.compile(
    r"(?:\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)|(?:module\.)?exports\.([A-Za-z_$][\w$]*)|^\s*([A-Za-z_$][\w$]*)\s*(?=:))"
    r"\s*(?::[^=\n]+)?[=:]\s*(?:[\w.]+\(\s*)?(?:async\s+)?(?:function\s*[\w$]*\s*)?(\(|[A-Za-z_$][\w$]*\s*=>)",
    re.M,
)
_JS_METHOD = re.compile(r"^[ \t]+(?:public\s+|private\s+|protected\s+|static\s+)*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*(?::[^{\n]+)?\{", re.M)
_JS_KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "return", "constructor", "with"}


def _js_body(code: str, after: int) -> tuple[int, int] | None:
    """Body span following a parameter list."""

    m = re.compile(r"\s*(?::\s*[^={\n;]+(?:\{[^}]*\})?[^={\n;]*)?\s*(=>)?\s*").match(code, after)
    if m is None:
        return None
    pos = m.end()
    if pos < len(code) and code[pos] == "{":
        end = _close(code, pos)
        return (pos + 1, end) if end > 0 else None
    if m.group(1):
        if pos < len(code) and code[pos] == "(":
            end = _close(code, pos)
            return (pos, end + 1) if end > 0 else None
        end = code.find("\n", pos)
        return (pos, len(code) if end < 0 else end)
    return None


def _js_module(inv: Inventory, src: Source, spec: str) -> str:
    import posixpath

    if spec.startswith("."):
        bases = [posixpath.normpath(posixpath.join(posixpath.dirname(src.path), spec))]
    elif spec.startswith(("@/", "~/")):
        bases = [spec[2:], "src/" + spec[2:]]
    else:
        return ""
    for base in bases:
        stem = re.sub(r"\.(?:js|mjs|cjs)$", "", base)
        for cand in (base, *[stem + e for e in JS_EXTS], *[f"{base}/index{e}" for e in JS_EXTS]):
            if cand in inv.sources:
                return cand
    return ""


def _index_js(inv: Inventory, src: Source) -> None:
    code = src.code
    lines = _Lines(code)
    for m in re.finditer(r"import\s+([^;'\"]+?)\s+from\s*['\"]([^'\"]+)['\"]", code):
        target = _js_module(inv, src, m.group(2))
        if target:
            for ident in re.findall(r"[A-Za-z_$][\w$]*", m.group(1)):
                if ident not in {"as", "type"}:
                    src.imports[ident] = target
    for m in re.finditer(r"(?:const|let|var)\s+(\{[^}]*\}|[\w$]+)\s*=\s*require\(\s*['\"]([^'\"]+)['\"]", code):
        target = _js_module(inv, src, m.group(2))
        if target:
            for ident in re.findall(r"[A-Za-z_$][\w$]*", m.group(1)):
                src.imports[ident] = target
    for m in re.finditer(r"(?m)^(?:export\s+)?(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]+)?=\s*([^\n]+)", code):
        src.consts.setdefault(m.group(1), m.group(2).rstrip(";"))
    for m in _JS_FN.finditer(code):
        p0 = m.end() - 1
        p1 = _close(code, p0)
        span = _js_body(code, p1 + 1) if p1 > 0 else None
        if span:
            inv.add_func(_js_func(src, lines, m.group(1), m.start(), code[p0 + 1 : p1], *span))
    for m in _JS_ARROW.finditer(code):
        name = m.group(1) or m.group(2) or m.group(3)
        if m.group(4) == "(":
            p0 = m.end() - 1
            p1 = _close(code, p0)
            if p1 < 0:
                continue
            span = _js_body(code, p1 + 1)
            params = code[p0 + 1 : p1]
        else:
            params = m.group(4).split("=")[0].strip()
            span = _js_body(code, m.end() - 2)
        if span:
            inv.add_func(_js_func(src, lines, name, m.start(), params, *span))
    if re.search(r"\bclass\s+\w+", code):
        for m in _JS_METHOD.finditer(code):
            if m.group(1) in _JS_KEYWORDS:
                continue
            b0 = m.end() - 1
            b1 = _close(code, b0)
            if b1 > 0:
                inv.add_func(_js_func(src, lines, m.group(1), m.start(), m.group(2), b0 + 1, b1, owner="class"))


def _next_kind(path: str) -> str:
    p = "/" + path
    if re.search(r"/app/(?:.*/)?route\.(?:ts|js|tsx|jsx)$", p):
        return "app"
    if re.search(r"/pages/api/.*\.(?:ts|js)$", p):
        return "pages"
    return ""


_JS_ROUTE = re.compile(r"\b([A-Za-z_$][\w$]*)\.(get|post|put|patch|delete|all)\s*\(\s*(['\"`])(/[^'\"`]*)\3\s*,")
_JS_USE = re.compile(r"\b([A-Za-z_$][\w$]*)\.use\s*\(")
_NOT_ROUTER = {"axios", "http", "https", "client", "api", "request", "ky", "got", "superagent", "agent", "instance",
               "apiClient", "httpClient", "$http", "fetcher", "cy", "supertest", "map", "cache", "params", "searchParams", "headers"}


def _js_handler(inv: Inventory, src: Source, lines: _Lines, offset: int, text: str, label: str):
    """Return (handler, wrapper expressions) for a route argument."""

    lead = len(text) - len(text.lstrip())
    offset += lead
    arg = text.strip()
    if re.fullmatch(r"[A-Za-z_$][\w$.]*", arg):
        return inv.resolve(arg, src.path), []
    m = re.match(r"([A-Za-z_$][\w$.]*)\s*\(", arg)
    if m and m.group(1) not in {"async", "function"}:
        p0 = m.end() - 1
        p1 = _close(arg, p0)
        if p1 > 0:
            for off, inner in reversed(_split_args(arg[p0 + 1 : p1])):
                func, wraps = _js_handler(inv, src, lines, offset + p0 + 1 + off, inner, label)
                if func is not None:
                    return func, [m.group(1), *wraps]
        return None, []
    m = re.match(r"(?:async\s+)?(?:function\s*[\w$]*\s*)?(\(|[A-Za-z_$][\w$]*\s*=>)", arg)
    if not m:
        return None, []
    if m.group(1) == "(":
        p0 = offset + m.end() - 1
        p1 = _close(src.code, p0)
        if p1 < 0:
            return None, []
        params, after = src.code[p0 + 1 : p1], p1 + 1
    else:
        params, after = m.group(1).split("=")[0].strip(), offset + m.end() - 2
    span = _js_body(src.code, after)
    if not span:
        return None, []
    return _js_func(src, lines, label, offset, params, *span), []


def _js_entries(inv: Inventory) -> None:
    js = [s for s in inv.sources.values() if s.lang == "js"]
    if not js:
        return
    # (file, router) -> [(offset, prefix, expr, ref)]
    uses: dict[tuple[str, str], list[tuple[int, str, str, Ref]]] = {}
    mounted: dict[str, tuple[tuple[str, str], int, str, list[tuple[str, Ref]]]] = {}
    for src in js:
        lines = _Lines(src.code)
        for m in _JS_USE.finditer(src.code):
            p0 = m.end() - 1
            p1 = _close(src.code, p0)
            if p1 < 0:
                continue
            args = [a.strip() for _, a in _split_args(src.code[p0 + 1 : p1])]
            prefix = ""
            if args and re.fullmatch(r"['\"`]/[^'\"`]*['\"`]", args[0]):
                prefix = args.pop(0)[1:-1]
            ref_line = lines.at(m.start())
            key = (src.path, m.group(1))
            chain: list[tuple[str, Ref]] = []
            for arg in args:
                target = src.imports.get(arg, "")
                req = re.match(r"require\(\s*['\"]([^'\"]+)", arg)
                if req:
                    target = _js_module(inv, src, req.group(1))
                if target and _JS_ROUTE.search(inv.sources[target].code):
                    mounted[target] = (key, m.start(), prefix, list(chain))
                    continue
                ref = Ref(src.path, ref_line, f"{m.group(1)}.use({arg[:60]})")
                chain.append((arg, ref))
                uses.setdefault(key, []).append((m.start(), prefix, arg, ref))
        for m in re.finditer(r"\b([A-Za-z_$][\w$]*)\.addHook\s*\(\s*['\"](?:onRequest|preHandler|preValidation)['\"]\s*,\s*([\w$.]+)", src.code):
            uses.setdefault((src.path, m.group(1)), []).append((0, "", m.group(2), Ref(src.path, lines.at(m.start()), f"hook {m.group(2)}")))

    next_mw: list[tuple[str, Ref]] = []
    for src in js:
        if re.search(r"(?:^|/)(?:middleware|proxy)\.(?:ts|js)$", src.path) and re.search(r"next/server|next-auth|clerk|auth", src.code):
            if re.search(r"(?i)auth|session|token|jwt|clerk|getUser", src.code):
                next_mw.append(("@next-mw", Ref(src.path, 1, "Next.js middleware")))

    for src in js:
        code = src.code
        lines = _Lines(code)
        fw = next((n for n in ("fastify", "hono", "koa", "express") if n in src.text), "node-web")
        for m in _JS_ROUTE.finditer(code):
            recv, method, route = m.group(1), m.group(2).upper(), m.group(4)
            if recv in _NOT_ROUTER:
                continue
            p0 = code.index("(", m.end(2))
            p1 = _close(code, p0)
            if p1 < 0:
                continue
            args = _split_args(code[p0 + 1 : p1])[1:]
            if not args:
                continue
            line = lines.at(m.start())
            off, last = args[-1]
            func, wraps = _js_handler(inv, src, lines, p0 + 1 + off, last, f"{method} {route}")
            if func is None:
                continue
            guards = [(a.strip(), Ref(src.path, line, f"middleware {a.strip()[:60]}")) for _, a in args[:-1]]
            guards += [(w, Ref(src.path, line, f"{w}(...)")) for w in wraps]
            partial = None
            key, pos, full = (src.path, recv), m.start(), route
            for _hop in range(3):
                for uoff, prefix, expr, ref in uses.get(key, []):
                    if uoff > pos:
                        continue
                    if not prefix or prefix == "/" or full.startswith(prefix):
                        guards.append((expr, ref))
                    elif re.search(r"(?i)auth|jwt|protect|login|session|guard", expr):
                        partial = ref
                if key[0] not in mounted:
                    break
                key, pos, prefix, chain = mounted[key[0]]
                guards.extend(chain)
                full = prefix.rstrip("/") + full
            entry = Entry(fw, "http", f"{method} {full}", src.path, line, func, method, full, guard_exprs=guards, app=recv)
            entry.partial_guard = partial
            entry.inputs = [p for p in func.params if p not in {"req", "res", "next", "request", "reply", "response", "c", "ctx"}]
            inv.entries.append(entry)

        kind = _next_kind(src.path)
        if kind:
            seg = re.sub(r"^.*?(?:/|^)(?:app|pages)(?=/)", "", "/" + src.path)
            route = re.sub(r"(?:/route|/index)?\.\w+$", "", seg) or "/"
            route = re.sub(r"/\([^)]*\)", "", route)
            for func in src.funcs:
                head = inv.line(src.path, func.start)
                if kind == "app" and func.name in {"GET", "POST", "PUT", "PATCH", "DELETE"} and "export" in head:
                    method = func.name
                elif kind == "pages" and ("export default" in head or re.search(rf"export\s+default\s+(?:[\w.]+\()?{re.escape(func.name)}\b", code)):
                    method = "ANY"
                else:
                    continue
                guards = list(next_mw)
                w = re.search(rf"(?:=\s*|export\s+default\s+)([\w.]+)\(", head) or re.search(rf"export\s+default\s+([\w.]+)\(\s*{re.escape(func.name)}", code)
                if w and w.group(1) not in {"async"}:
                    guards.append((w.group(1), Ref(src.path, func.start, f"{w.group(1)}(...)")))
                inv.entries.append(Entry("nextjs", "http", f"{method} {route}", src.path, func.start, func, method, route, guard_exprs=guards,
                                         inputs=[p for p in func.params[1:] if p in {"params", "id", "slug"}] if kind == "app" else []))
        if re.match(r"\s*['\"]use server['\"]", code):
            for func in src.funcs:
                if "export" in inv.line(src.path, func.start):
                    inv.entries.append(Entry("nextjs", "http", f"server action {func.name}", src.path, func.start, func, "ACTION",
                                             inputs=[p for p in func.params if p not in {"prevState", "state"}]))
        if re.search(r"socket\.io|socketio", src.text):
            for m in re.finditer(r"\b\w*[sS]ocket\.on\s*\(\s*['\"]([\w:.-]+)['\"]\s*,", code):
                if m.group(1) in {"disconnect", "connect", "connection", "error"}:
                    continue
                p0 = code.index("(", m.start())
                p1 = _close(code, p0)
                args = _split_args(code[p0 + 1 : p1]) if p1 > 0 else []
                if len(args) < 2:
                    continue
                func, _ = _js_handler(inv, src, lines, p0 + 1 + args[-1][0], args[-1][1], m.group(1))
                if func is not None:
                    inv.entries.append(Entry("socketio", "websocket", f"socket event {m.group(1)}", src.path, lines.at(m.start()), func, "WS",
                                             guard_exprs=[(e, r) for k, v in uses.items() if k[0] == src.path for _, _, e, r in v],
                                             inputs=list(func.params)))
        if re.search(r"graphql|@apollo", src.text):
            for block in re.finditer(r"\b(Query|Mutation)\s*:\s*\{", code):
                b0 = block.end() - 1
                b1 = _close(code, b0)
                if b1 < 0:
                    continue
                lo, hi = lines.at(b0), lines.at(b1)
                for func in src.funcs:
                    if lo <= func.start <= hi and func.end <= hi:
                        inv.entries.append(Entry("graphql", "graphql", f"GraphQL {block.group(1)}.{func.name}", src.path, func.start, func,
                                                 block.group(1).upper(),
                                                 inputs=[p for p in func.params if p not in {"_", "_parent", "parent", "root", "__", "ctx", "context", "info", "user", "prisma", "db"}]))
        for m in re.finditer(r"\b\w+\.(?:tool|registerTool)\s*\(\s*['\"]([\w.-]+)['\"]\s*,", code):
            if "modelcontextprotocol" not in src.text:
                break
            p0 = code.index("(", m.start())
            p1 = _close(code, p0)
            args = _split_args(code[p0 + 1 : p1]) if p1 > 0 else []
            if len(args) >= 2:
                func, _ = _js_handler(inv, src, lines, p0 + 1 + args[-1][0], args[-1][1], m.group(1))
                if func is not None:
                    inv.entries.append(Entry("mcp", "tool", f"MCP tool {m.group(1)}", src.path, lines.at(m.start()), func, "TOOL", inputs=list(func.params)))
        if not kind:
            for func in src.funcs:
                if func.name == "handler" and func.params[:1] == ["event"] and re.search(r"export", inv.line(src.path, func.start)):
                    inv.entries.append(Entry("serverless", "function", "function handler", src.path, func.start, func, "ANY"))
