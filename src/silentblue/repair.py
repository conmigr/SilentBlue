"""Snippet-aware remediation builder with concrete replacement code and security rationale.

Every source, manifest, and deployment remediation explains *why* the change closes
the control gap and supplies concrete replacement code tailored to the cited file and snippet.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from silentblue.models import Finding

_SPLIT = re.compile(r"[.+_-]")
_ASSIGN_LHS = re.compile(r"^\s*(?:(?:const|let|var|export\s+const|public|private|final|String|var)\s+)?([A-Za-z_$][\w$]*)\s*[:=]")
_YAML_KEY = re.compile(r'^\s*["\']?([A-Za-z_][\w.-]*)["\']?\s*:')
_DB_CALL = re.compile(r"^(?P<indent>\s*)(?P<prefix>.*?\b(?P<recv>[\w.]+)\.(?P<method>execute|executemany|query|Query|QueryRow)\s*)\((?P<args>.*)\)\s*;?\s*$")
_INTERP_VAR = re.compile(
    r"\{([^}]+)\}"
    r"|\+\s*([A-Za-z_][\w.]*(?:\([^()\n]*\)|\[[^\]\n]*\])?)"
    r"|%\s*\(?([A-Za-z_][\w.]*)"
)


def synthesize_remediation(finding: Finding, *, context: str = "") -> str:
    """Build concrete replacement code and an explanation of why it fixes the flaw."""

    body = finding.remediation.strip()
    if "```" in body:
        return body
    if finding.verdict in {"hygiene", "latent"} or body.startswith("No safe patch."):
        return body
    if finding.rule_id == "dependency-vulnerable":
        return body
    if finding.origin == "assessment":
        return body

    ext = _ext(finding.file)
    snippet = finding.snippet.strip()
    built = _build_for_rule(finding.rule_id, finding.file, finding.line, ext, snippet, context=context)
    if built is not None:
        prose, lang, code = built
        if code.strip():
            return f"{prose}\n\n```{lang}\n{code.rstrip()}\n```"
        return prose
    return body


def choose_fixed(installed: str, fixes: list[str]) -> tuple[str, str]:
    """Pick a fixed version that is newer than the installed one.

    The reason is empty when the versions ordered cleanly, ``unordered`` when
    they did not, ``not-newer`` when every named fix is at or below the
    installed version, and ``none`` when the advisory names no fix.
    """

    cleaned: list[str] = []
    for item in fixes:
        text = item.strip()
        if text and text not in cleaned:
            cleaned.append(text)
    if not cleaned:
        return "", "none"
    current = _version_key(installed)
    keys = [_version_key(item) for item in cleaned]
    if current is not None and all(key is not None for key in keys):
        newer = [item for item, key in zip(cleaned, keys, strict=True) if key > current]
        if not newer:
            return "", "not-newer"
        return min(newer, key=_version_key), ""
    for item in cleaned:
        if item != installed:
            return item, "unordered"
    return "", "none"


def upgrade_remediation(
    *,
    ecosystem: str,
    name: str,
    version: str,
    file: str,
    line: int,
    advisory_id: str,
    fixed: str,
    reason: str,
    fixes: list[str],
    direct: bool | None,
) -> str:
    """Safe upgrade steps and exact commands for one upstream advisory."""

    relation = _relation(name, direct)
    if reason == "not-newer":
        named = ", ".join(fixes)
        return (
            f"{advisory_id} names these fixed versions for {name}: {named}. "
            f"{version} is already outside that range. The finding is already clear. "
            f"Do not delete {name}. {relation} {_SAFETY}"
        )
    if not fixed:
        return (
            f"{advisory_id} does not name a fixed version for {ecosystem} {name} {version} in {file}:{line}. "
            f"The advisory data is missing a patched version. Do not guess a version. Do not delete {name}. "
            f"Track upstream releases for a patched version or isolate callers of {name} behind strict input checks until a fix ships. "
            f"{relation} {_SAFETY}"
        )
    caution = ""
    if reason == "unordered":
        caution = (
            f" The version strings could not be ordered against {version}, "
            f"so confirm {fixed} is outside the affected range before shipping."
        )
    prose, cmd_block = _refresh(file, ecosystem, name, fixed)
    return (
        f"Upgrading {ecosystem} {name} from {version} to {fixed} in {file}:{line} replaces the affected "
        f"package release cited by {advisory_id} with the upstream build that patches the flaw. "
        f"The parsed fixed version is {fixed}. Move {ecosystem} {name} from {version} to {fixed}.{caution} "
        f"{relation} {prose} "
        f"After the lockfile changes, the resolved version must be {fixed}, not {version}. "
        f"{_SAFETY}\n\n```sh\n{cmd_block}\n```"
    )


_SAFETY = (
    "Leave certificate verification on. "
    "Do not use cleartext HTTP, a trusted-host flag, a checksum bypass, or a script piped into a shell."
)


def _relation(name: str, direct: bool | None) -> str:
    if direct is True:
        return f"{name} is a direct dependency."
    if direct is False:
        return (
            f"{name} is transitive. Upgrade the direct dependency that requires it so the lockfile "
            f"resolves the fixed version. If that dependency cannot move yet, add an override in the same tool. "
            f"Do not vendor a second copy of {name}."
        )
    return "The lockfile does not say whether this package is direct."


def _refresh(file: str, ecosystem: str, name: str, fixed: str) -> tuple[str, str]:
    base = file.replace("\\", "/").rsplit("/", 1)[-1].lower()
    where = _where(file)
    cd_line = _cd_prefix(file)
    if base.startswith("requirements") or base == "constraints.txt":
        return (
            f"Set {name}=={fixed} on the evidence line in {file}. "
            f"{where}, run python -m pip install -r {base}. Confirm that file pins {fixed}.",
            f"# In {file}:\n{name}=={fixed}\n\n{cd_line}python -m pip install -r {base}",
        )
    if base == "uv.lock":
        return (
            f"Set the manifest pin for {name} to {fixed}. "
            f"{where}, run uv lock. Do not pass --allow-insecure-host. Confirm {file} resolves {name} {fixed}.",
            f'# In pyproject.toml: "{name}>={fixed}"\n{cd_line}uv lock --upgrade-package {name}',
        )
    if base == "poetry.lock":
        return (
            f"Set {name} to {fixed} in pyproject.toml. "
            f"{where}, run poetry update {name}. Confirm {file} resolves {fixed}.",
            f'{cd_line}poetry add "{name}=={fixed}"',
        )
    if base == "pipfile.lock":
        return (
            f'Set {name} = "=={fixed}" in the Pipfile. '
            f"{where}, run pipenv lock. Confirm {file} resolves {fixed}.",
            f'# In Pipfile:\n{name} = "=={fixed}"\n\n{cd_line}pipenv lock',
        )
    if base in {"package-lock.json", "npm-shrinkwrap.json"}:
        return (
            f"{where}, run npm install {name}@{fixed} --save-exact. "
            f"Leave strict-ssl on. Confirm {file} resolves {fixed}.",
            f"{cd_line}npm install {name}@{fixed} --save-exact",
        )
    if base == "yarn.lock":
        return (
            f"Use the Yarn that wrote {file}: {where}, run yarn up {name}@{fixed}, "
            f"or yarn upgrade {name}@{fixed} --exact on Yarn 1. Confirm {file} resolves {fixed}.",
            f"{cd_line}yarn up {name}@{fixed}",
        )
    if base == "pnpm-lock.yaml":
        return (
            f"{where}, run pnpm add {name}@{fixed} --save-exact. Confirm {file} resolves {fixed}.",
            f"{cd_line}pnpm add {name}@{fixed} --save-exact",
        )
    if base in {"go.mod", "go.sum"}:
        module = _go_version(fixed)
        return (
            f"{where}, run go get {name}@{module}, then go mod tidy. "
            f"Confirm go.mod lists {module}. Do not add a replace line to an unpinned fork, "
            f"and do not disable the checksum database.",
            f"{cd_line}go get {name}@{module}\n{cd_line}go mod tidy",
        )
    if base == "cargo.lock":
        return (
            f"{where}, run cargo update -p {name} --precise {fixed}. Confirm {file} resolves {fixed}.",
            f"{cd_line}cargo update -p {name} --precise {fixed}",
        )
    if base == "gemfile.lock":
        return (
            f"{where}, set the gem to {fixed} and run bundle update {name}. Confirm {file} resolves {fixed}.",
            f"{cd_line}bundle update {name} --conservative",
        )
    if base == "composer.lock":
        return (
            f"{where}, run composer require {name}:{fixed}. Leave secure-http true. Confirm {file} resolves {fixed}.",
            f"{cd_line}composer require {name}:{fixed}",
        )
    if base == "pom.xml":
        return (
            f"Set the version of {name} to {fixed} in {file}. "
            f"Do not add a repository that uses cleartext HTTP. Confirm the resolved version is {fixed}.",
            f"<!-- In {file} -->\n<version>{fixed}</version>",
        )
    if base == "gradle.lockfile":
        return (
            f"Set {name} to {fixed} in the Gradle dependency this lockfile pins, then regenerate {file}. "
            f"Do not add a repository that uses cleartext HTTP. Confirm the locked version is {fixed}.",
            f"{cd_line}./gradlew dependencies --write-locks",
        )
    if base == "packages.lock.json":
        return (
            f"{where}, run dotnet add package {name} --version {fixed}. Confirm {file} resolves {fixed}.",
            f"{cd_line}dotnet add package {name} --version {fixed}",
        )
    if base == "conan.lock":
        return (
            f"Set {name}/{fixed} in the conanfile that {file} locks and regenerate the lock over HTTPS. "
            f"Confirm {file} resolves {fixed}.",
            f"{cd_line}conan lock create .",
        )
    return (
        f"Set {ecosystem} {name} to {fixed} in {file} and refresh that lockfile with its own tool over HTTPS. "
        f"Confirm the resolved version is {fixed}.",
        f"# Update {name} to {fixed} in {file}",
    )


def _cd_prefix(file: str) -> str:
    parent = file.replace("\\", "/")
    if "/" not in parent:
        return ""
    folder = parent.rsplit("/", 1)[0]
    return f"cd {folder} && "


def _where(file: str) -> str:
    parent = file.replace("\\", "/")
    if "/" not in parent:
        return "In the repository root"
    return f"In {parent.rsplit('/', 1)[0]}"


def _go_version(fixed: str) -> str:
    text = fixed.strip()
    if text[:1] in {"v", "V"}:
        return text
    if text[:1].isdigit():
        return f"v{text}"
    return text


def _version_key(value: str) -> tuple[int, ...] | None:
    text = value.strip()
    if len(text) > 1 and text[0] in {"v", "V"} and text[1].isdigit():
        text = text[1:]
    parts: list[int] = []
    for piece in _SPLIT.split(text):
        if not piece:
            continue
        if not piece.isdigit():
            return None
        parts.append(int(piece))
    if not parts:
        return None
    return tuple(parts)


def _ext(file: str) -> str:
    base = file.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base in {"dockerfile", "containerfile"} or base.endswith(".dockerfile"):
        return "dockerfile"
    if "." not in base:
        return base
    return base.rsplit(".", 1)[-1]


def _env_var_name(snippet: str, default: str = "APP_SECRET") -> tuple[str, str]:
    match = _ASSIGN_LHS.match(snippet)
    if match:
        lhs = match.group(1)
        s1 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", lhs)
        env = re.sub(r"[^A-Za-z0-9]+", "_", s1).strip("_").upper() or default
        return lhs, env
    ymatch = _YAML_KEY.match(snippet)
    if ymatch:
        key = ymatch.group(1)
        env = re.sub(r"[^A-Za-z0-9]+", "_", key).strip("_").upper() or default
        return key, env
    return "secret_value", default


def _sql_rewrite(ext: str, snippet: str) -> tuple[str, str]:
    vars_found: list[str] = []
    for match in _INTERP_VAR.finditer(snippet):
        ident = next((g for g in match.groups() if g), "")
        if ident and ident not in {"SELECT", "FROM", "WHERE", "AND", "OR"} and ident not in vars_found:
            vars_found.append(ident)
    param = vars_found[0] if vars_found else "param_value"
    param_tuple = ", ".join(vars_found) + ("," if len(vars_found) == 1 else "") if vars_found else "param_value,"

    db_match = _DB_CALL.match(snippet)
    recv_call = f"{db_match.group('prefix')}" if db_match else "cursor.execute"
    use_pct = "%s" in snippet or "psycopg" in snippet.lower()
    ph = "%s" if use_pct else "?"

    sql_hint = "SELECT * FROM records WHERE id = " + ph
    q_match = re.search(r"""(?:f?['"`])(\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"`{+$%]*)""", snippet, re.IGNORECASE)
    if q_match:
        stem = " ".join(q_match.group(1).split()).rstrip("+ ")
        if stem:
            sql_hint = f"{stem} {ph}" if not stem.endswith(("=", "LIKE", "IN", "(")) else f"{stem} {ph}"

    if ext in {"js", "ts", "tsx", "jsx"}:
        js_params = ", ".join(vars_found) if vars_found else "paramValue"
        js_sql = sql_hint.replace(ph, "$1")
        return "javascript", f'await db.query("{js_sql}", [{js_params}]);'
    if ext == "go":
        go_params = ", ".join(vars_found) if vars_found else "paramValue"
        go_sql = sql_hint.replace(ph, "$1")
        return "go", f'rows, err := db.QueryContext(ctx, "{go_sql}", {go_params})'
    if ext == "rs":
        rs_param = param
        rs_sql = sql_hint.replace(ph, "$1")
        return "rust", f'sqlx::query("{rs_sql}")\n    .bind({rs_param})\n    .fetch_all(&pool)\n    .await?;'
    if ext == "java":
        return (
            "java",
            f'try (PreparedStatement stmt = conn.prepareStatement("{sql_hint.replace(ph, "?")}")) {{\n'
            f"    stmt.setString(1, {param});\n"
            "    try (ResultSet rs = stmt.executeQuery()) { /* read rows */ }\n"
            "}",
        )
    if ext == "cs":
        return (
            "csharp",
            f'using var cmd = new SqlCommand("{sql_hint.replace(ph, "@p0")}", conn);\n'
            f'cmd.Parameters.AddWithValue("@p0", {param});',
        )
    return "python", f'{recv_call.strip()}("{sql_hint}", ({param_tuple}))'


def _build_for_rule(
    rule_id: str,
    file: str,
    line: int,
    ext: str,
    snippet: str,
    *,
    context: str = "",
) -> tuple[str, str, str] | None:
    if rule_id in {"hardcoded-secret", "default-credential"}:
        lhs, env = _env_var_name(snippet, "APP_PASSWORD" if rule_id == "default-credential" else "API_SECRET")
        why = (
            f"Remove the literal credential at {file}:{line}, rotate or revoke the exposed value at the issuer, "
            f"and read {env} from the process environment or secret manager at startup. Externalizing secrets "
            "keeps live credentials out of git history and lets each environment rotate keys independently."
        )
        if ext in {"js", "ts", "tsx", "jsx"}:
            return why, "javascript", f'const {lhs} = process.env.{env};\nif (!{lhs}) {{\n  throw new Error("{env} environment variable is required");\n}}'
        if ext == "go":
            return why, "go", f'{lhs} := os.Getenv("{env}")\nif {lhs} == "" {{\n    log.Fatalf("{env} must be set")\n}}'
        if ext == "rb":
            return why, "ruby", f'{lhs} = ENV.fetch("{env}")'
        if ext == "php":
            return why, "php", f'${lhs} = getenv("{env}") ?: throw new RuntimeException("{env} must be set");'
        if ext == "java":
            return why, "java", f'String {lhs} = Objects.requireNonNull(System.getenv("{env}"), "{env} must be set");'
        if ext == "cs":
            return why, "csharp", f'var {lhs} = Environment.GetEnvironmentVariable("{env}")\n    ?? throw new InvalidOperationException("{env} must be set");'
        if ext in {"yml", "yaml"}:
            return why, "yaml", f'{lhs}: "${{{env}}}"'
        if ext in {"env", "ini", "conf", "cfg"} or file.endswith(".env"):
            return why, "ini", f"# Set {env} in the deployment secret store instead of committing a value:\n{env}="
        return why, "python", f'import os\n\n{lhs} = os.environ["{env}"]'

    if rule_id == "sql-unparameterized":
        lang, code = _sql_rewrite(ext, snippet)
        why = (
            f"Replace the dynamically assembled SQL at {file}:{line} with a constant SQL statement and bound "
            "parameters. Parameter binding transmits the SQL command structure and caller values separately to the "
            "database driver, ensuring quotes, comments, and SQL keywords in caller input are treated strictly as data."
        )
        return why, lang, code

    if rule_id == "unsafe-deserialization":
        lhs, _ = _env_var_name(snippet)
        has_lhs = _ASSIGN_LHS.match(snippet) is not None
        prefix = f"{lhs} = " if has_lhs else ""
        if "yaml.load" in snippet:
            arg_m = re.search(r"yaml\.load\s*\(\s*([^,)\n]+)", snippet)
            arg = arg_m.group(1).strip() if arg_m else "stream"
            return (
                f"Replace yaml.load with yaml.safe_load at {file}:{line}. yaml.safe_load restricts YAML tags to "
                "standard scalar, list, and mapping primitives and refuses to construct arbitrary Python objects.",
                "python",
                f"{prefix}yaml.safe_load({arg})",
            )
        if ext == "rb" or "Marshal.load" in snippet:
            return (
                f"Replace Marshal.load at {file}:{line} with JSON.parse. JSON parsing decodes primitive data structures "
                "only and cannot instantiate arbitrary Ruby classes or gadget chains from untrusted bytes.",
                "ruby",
                f"{prefix}JSON.parse(raw_payload)",
            )
        if ext == "php" or "unserialize(" in snippet:
            return (
                f"Replace unserialize() at {file}:{line} with json_decode(). Decoding JSON produces associative arrays "
                "and primitives without invoking PHP magic wakeup/destruct methods on attacker-chosen classes.",
                "php",
                f"${lhs if has_lhs else 'data'} = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);",
            )
        if ext == "java" or "ObjectInputStream" in snippet:
            return (
                f"Replace ObjectInputStream at {file}:{line} with a typed JSON mapper bound to an explicit DTO class. "
                "Binding to a fixed DTO prevents arbitrary classpath gadget instantiation during deserialization.",
                "java",
                "ObjectMapper mapper = new ObjectMapper();\nPayloadDto data = mapper.readValue(inputStream, PayloadDto.class);",
            )
        if ext == "cs" or "BinaryFormatter" in snippet:
            return (
                f"Replace BinaryFormatter at {file}:{line} with System.Text.Json.JsonSerializer bound to a concrete "
                "DTO type. JsonSerializer does not instantiate arbitrary runtime types embedded in the stream.",
                "csharp",
                "var data = JsonSerializer.Deserialize<PayloadDto>(stream);",
            )
        arg_m = re.search(r"(?:pickle\.loads?|jsonpickle\.decode)\s*\(\s*([^,)\n]+)", snippet)
        arg = arg_m.group(1).strip() if arg_m else "raw_payload"
        return (
            f"Replace object deserialization at {file}:{line} with json.loads (and validate against an explicit schema "
            "or dataclass). JSON decoding constructs primitive Python dicts, lists, strings, and numbers only, "
            "preventing __reduce__ hooks or arbitrary class constructors from executing.",
            "python",
            f"import json\n\n{prefix}json.loads({arg})",
        )

    if rule_id in {"shell-command", "shell-enabled"}:
        why = (
            f"Execute the target program directly as an argument vector at {file}:{line} with shell interpretation "
            "disabled. Passing an argv list invokes the OS process loader directly without /bin/sh or cmd.exe, "
            "so shell metacharacters (;, |, &&, $()) in arguments cannot spawn extra commands."
        )
        if ext in {"js", "ts", "tsx", "jsx"} or "execSync" in snippet or "child_process" in snippet:
            cmd_m = re.search(r"[`'\"]([a-zA-Z0-9_./-]+)\s+\$\{([^}]+)\}[`'\"]", snippet)
            prog = cmd_m.group(1) if cmd_m else "command"
            arg = cmd_m.group(2).strip() if cmd_m else "arg"
            return why, "javascript", f'import {{ execFileSync }} from "node:child_process";\n\nexecFileSync("{prog}", [{arg}], {{ stdio: "inherit" }});'
        if ext == "go":
            return why, "go", 'cmd := exec.CommandContext(ctx, binaryPath, arg1, arg2)\nout, err := cmd.CombinedOutput()'
        if ext == "rs":
            return why, "rust", 'let status = std::process::Command::new(binary_path)\n    .arg(arg1)\n    .status()?;'
        if ext == "java":
            return why, "java", 'Process proc = new ProcessBuilder(List.of(binaryPath, arg1)).start();'
        if ext == "rb":
            return why, "ruby", 'system(binary_path, arg1, exception: true)'
        if ext == "php":
            return why, "php", '$proc = proc_open([$binaryPath, $arg1], $descriptors, $pipes);'
        if ext == "cs":
            return why, "csharp", 'var psi = new ProcessStartInfo(binaryPath) { UseShellExecute = false };\npsi.ArgumentList.Add(arg1);\nusing var proc = Process.Start(psi);'
        if ext in {"c", "cpp", "cc", "h"}:
            return why, "c", 'char *const argv[] = { "/usr/bin/tool", arg, NULL };\nexecve(argv[0], argv, envp);'
        f_m = re.search(r"""os\.system\(\s*f['"]([a-zA-Z0-9_./-]+)\s+\{([^}]+)\}['"]\s*\)""", snippet)
        if f_m:
            prog, arg = f_m.group(1), f_m.group(2).strip()
            return why, "python", f'import subprocess\n\nsubprocess.run(["{prog}", "--", str({arg})], check=True, shell=False)'
        sub_m = re.search(r"subprocess\.(run|Popen|call|check_call|check_output)\s*\(\s*([^,)\n]+)", snippet)
        if sub_m:
            fn, first_arg = sub_m.group(1), sub_m.group(2).strip()
            if first_arg.startswith("["):
                return why, "python", f"subprocess.{fn}({first_arg}, check=True, shell=False)"
            return why, "python", f"import shlex\nimport subprocess\n\nsubprocess.{fn}(shlex.split({first_arg}), check=True, shell=False)"
        return why, "python", 'import subprocess\n\nsubprocess.run([program, str(arg)], check=True, shell=False)'

    if rule_id == "dynamic-eval":
        why = (
            f"Remove runtime code evaluation at {file}:{line} and parse untrusted text with a structured data parser "
            "plus an explicit allow-list of operations. Data parsers decode literals without compiling or executing "
            "statements, imports, or function calls."
        )
        if ext in {"js", "ts", "tsx", "jsx"}:
            return why, "javascript", "const parsed = JSON.parse(rawInput);\nconst handler = ALLOWED_ACTIONS.get(parsed.action);\nif (!handler) throw new Error(\"Unsupported action\");\nconst result = handler(parsed.payload);"
        if ext in {"sh", "bash"}:
            return why, "bash", '# Execute array elements directly instead of eval:\n"${cmd[@]}"'
        if ext == "rb":
            return why, "ruby", "data = JSON.parse(raw_input)"
        if ext == "php":
            return why, "php", "$data = json_decode($rawInput, true, 512, JSON_THROW_ON_ERROR);"
        arg_m = re.search(r"\b(?:eval|exec)\s*\(\s*([^)\n]+)\)", snippet)
        arg = arg_m.group(1).strip() if arg_m else "raw_input"
        return why, "python", f"import json\n\ndata = json.loads({arg})"

    if rule_id == "tls-verify-disabled":
        window = f"{context}\n{snippet}" if context else snippet
        plain_http = "http://" in window.lower() and "https://" not in window.lower()
        why = (
            f"Re-enable TLS certificate and hostname verification at {file}:{line} (and pass a pinned CA bundle path "
            "if connecting to an internal PKI). Validating the server certificate chain prevents on-path attackers "
            "from impersonating the endpoint with a self-signed or mismatched certificate."
        )
        if plain_http:
            why = (
                f"The call at {file}:{line} disables TLS verification against a plain http:// URL in the surrounding "
                "context. Do not simply strip the insecure flag or flip verify=True without first switching the "
                "endpoint to https:// (with a valid certificate or pinned CA bundle via --cacert / verify='/path/to/ca.pem'); "
                "if the endpoint must remain cleartext during bootstrap (e.g., isolated ZTP), verify downloaded artifacts "
                "against a pinned SHA-256 digest."
            )
            if ext in {"sh", "bash", "ps1", ""}:
                cleaned = re.sub(r"\s+(?:-k|--insecure|--no-check-certificate)\b", "", snippet)
                cleaned = re.sub(r"http://", "https://", cleaned, flags=re.IGNORECASE)
                return why, "bash", f"# Migrate endpoint to HTTPS with a trusted CA bundle (or verify SHA-256 checksum):\n{cleaned}"
            if "verify=False" in snippet or "verify = False" in snippet:
                fixed_line = re.sub(r"\bverify\s*=\s*False\b", "verify='/etc/ssl/certs/ca-certificates.crt'", snippet)
                fixed_line = re.sub(r"http://", "https://", fixed_line, flags=re.IGNORECASE)
                return why, "python", fixed_line
        if "verify=False" in snippet or "verify = False" in snippet:
            fixed_line = re.sub(r"\bverify\s*=\s*False\b", "verify=True", snippet)
            return why, "python", fixed_line
        if "rejectUnauthorized" in snippet:
            fixed_line = re.sub(r"rejectUnauthorized\s*:\s*false", "rejectUnauthorized: true", snippet, flags=re.IGNORECASE)
            return why, "javascript", fixed_line
        if "InsecureSkipVerify" in snippet:
            fixed_line = re.sub(r"InsecureSkipVerify\s*:\s*true", "InsecureSkipVerify: false", snippet)
            return why, "go", fixed_line
        if "danger_accept_invalid_certs" in snippet:
            return why, "rust", "let client = reqwest::Client::builder()\n    .use_rustls_tls()\n    .build()?;"
        if "CURLOPT_SSL_VERIFYPEER" in snippet:
            lang = "php" if ext == "php" else "c"
            fixed_line = re.sub(r"(CURLOPT_SSL_VERIFYPEER\s*,\s*)(?:false|0)", r"\g<1>true" if lang == "php" else r"\g<1>1L", snippet, flags=re.IGNORECASE)
            return why, lang, fixed_line
        if ext in {"sh", "bash", "zsh", "ksh", "ash", "ps1"} or (
            ext == "" and re.search(r"\b(?:curl|wget)\b", snippet, re.IGNORECASE)
        ):
            fixed_line = re.sub(r"\s+(?:-k|--insecure|--no-check-certificate)\b", "", snippet)
            return why, "bash", fixed_line
        return why, "python", "response = client.get(url, verify=True)"

    if rule_id == "debug-enabled":
        why = (
            f"Default debug mode to false in {file}:{line} so deployed environments never expose interactive debuggers, "
            "local stack frames, or configuration dumps on error responses. Read an explicit opt-in flag only in local development."
        )
        if ext == "py":
            lhs, _ = _env_var_name(snippet, "APP_DEBUG")
            return why, "python", f'import os\n\n{lhs} = os.getenv("APP_DEBUG", "false").lower() == "true"'
        if ext in {"yml", "yaml"}:
            return why, "yaml", "debug: false"
        if ext == "json":
            return why, "json", '"Debug": false'
        return why, "ini", "DEBUG=false"

    if rule_id == "cors-wildcard":
        why = (
            f"Replace the wildcard CORS policy at {file}:{line} with an explicit allow-list of trusted frontend "
            "origins (scheme, host, and port). Explicit origins keep browsers from exposing API responses to scripts "
            "running on arbitrary third-party websites."
        )
        if "CORS_ORIGIN_ALLOW_ALL" in snippet:
            return why, "python", 'CORS_ORIGIN_ALLOW_ALL = False\nCORS_ALLOWED_ORIGINS = [\n    "https://app.example.com",\n]'
        if "allow_origins" in snippet:
            fixed_line = re.sub(r"""allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]""", 'allow_origins=["https://app.example.com"]', snippet)
            return why, "python", fixed_line
        return why, "javascript", 'res.setHeader("Access-Control-Allow-Origin", "https://app.example.com");\nres.setHeader("Vary", "Origin");'

    if rule_id == "token-in-web-storage":
        return (
            f"Remove the Web Storage token write at {file}:{line} and issue the session identifier from the server "
            "as an HttpOnly, Secure, SameSite cookie instead. HttpOnly cookies are attached by the browser automatically "
            "while remaining inaccessible to document.cookie and XSS payloads.",
            "javascript",
            '// Server login response sets:\n'
            '// Set-Cookie: session=<opaque_id>; HttpOnly; Secure; SameSite=Lax; Path=/\n\n'
            '// Client sends authenticated requests without reading the token in JS:\n'
            'await fetch("/api/session", { credentials: "include" });',
        )

    if rule_id == "credential-logged":
        why = (
            f"Strip the credential value from the log call at {file}:{line} and log a non-secret event name or "
            "request/user identifier instead. Keeping bearer tokens and passwords out of logs prevents replay from "
            "centralized log stores and diagnostic exports."
        )
        if ext in {"js", "ts", "tsx", "jsx"} or "console." in snippet:
            return why, "javascript", 'console.info("auth_state_checked", { authenticated: Boolean(token) });'
        return why, "python", 'logger.info("auth_event", extra={"user_id": user_id})'

    if rule_id == "html-parsed-from-string":
        why = (
            f"Replace raw HTML parsing at {file}:{line} with DOM text assignment or framework auto-escaped bindings. "
            "Assigning textContent inserts a DOM Text node without invoking the HTML parser, rendering <script> tags "
            "and event attributes inert."
        )
        if ".innerHTML" in snippet and "=" in snippet:
            lhs, rhs = snippet.split(".innerHTML", 1)
            rhs_val = rhs.split("=", 1)[1].strip() if "=" in rhs else "textValue"
            return why, "javascript", f"{lhs.strip()}.textContent = {rhs_val}"
        if "dangerouslySetInnerHTML" in snippet:
            return why, "tsx", "<div>{content}</div>"
        if "v-html" in snippet:
            return why, "html", "<div>{{ content }}</div>"
        return (
            why,
            "javascript",
            'const heading = document.createElement("h1");\nheading.textContent = String(title);\ncontainer.replaceChildren(heading);',
        )

    if rule_id == "nosql-unparameterized":
        return (
            f"Remove the $where JavaScript filter at {file}:{line} and query with typed field equality after casting "
            "input to a scalar string. Typed field selectors avoid server-side script evaluation and reject operator objects.",
            "javascript",
            "const rows = await db.collection(\"records\").find({ ownerId: String(inputId) }).toArray();",
        )

    if rule_id == "ldap-filter-assembled":
        return (
            f"Escape caller-supplied filter values with RFC 4515 character escaping at {file}:{line} before building "
            "the LDAP search filter. Escaping neutralizes *, (, ), \\, and NUL bytes so input cannot alter filter logic.",
            "python",
            "from ldap3.utils.conv import escape_filter_chars\n\nsafe_uid = escape_filter_chars(str(username))\nconn.search(base_dn, f\"(uid={safe_uid})\", attributes=[\"cn\", \"mail\"])",
        )

    if rule_id == "template-from-string":
        return (
            f"Load a static template file with autoescaping enabled at {file}:{line} and pass caller data as context "
            "variables instead of compiling caller strings as template source. Context variables are rendered as data "
            "and cannot execute template expressions.",
            "python",
            'from jinja2 import Environment, FileSystemLoader, select_autoescape\n\nenv = Environment(loader=FileSystemLoader("templates"), autoescape=select_autoescape(["html", "xml"]))\nrendered = env.get_template("view.html").render(value=user_value)',
        )

    if rule_id == "header-from-request":
        return (
            f"Validate the header value against an explicit allow-list and reject CR/LF characters at {file}:{line} "
            "before setting the response header. Rejecting control characters and unexpected values prevents HTTP "
            "header injection and cache poisoning.",
            "python",
            'if "\\r" in value or "\\n" in value or value not in ALLOWED_HEADER_VALUES:\n    raise ValueError("Invalid header value")\nresponse.headers["X-Correlation-Mode"] = value',
        )

    if rule_id == "path-from-request":
        why = (
            f"Canonicalize the target path under a fixed base directory at {file}:{line} and verify containment "
            "with is_relative_to before opening or serving the file. Canonical path verification blocks '../' segments "
            "and absolute paths from escaping the root directory."
        )
        if ext in {"js", "ts", "tsx", "jsx"}:
            return (
                why,
                "javascript",
                'import path from "node:path";\n\nconst root = path.resolve(STORAGE_ROOT);\nconst target = path.resolve(root, path.basename(String(req.params.file)));\nif (!target.startsWith(root + path.sep)) {\n  throw new Error("Path escapes storage root");\n}',
            )
        return (
            why,
            "python",
            'from pathlib import Path\n\nroot = Path(STORAGE_ROOT).resolve()\ntarget = (root / Path(filename).name).resolve()\nif not target.is_relative_to(root):\n    raise ValueError("Path escapes storage root")',
        )

    if rule_id == "request-url-from-input":
        return (
            f"Do not pass raw request URLs into the HTTP client at {file}:{line}; select the upstream base URL from "
            "server configuration or validate HTTPS scheme, an explicit hostname allow-list, and non-private resolved "
            "IPs. Restricting outbound targets prevents SSRF against cloud metadata services and internal networks.",
            "python",
            'from urllib.parse import urlsplit\n\nparsed = urlsplit(target_url)\nif parsed.scheme != "https" or parsed.hostname not in ALLOWED_UPSTREAM_HOSTS:\n    raise ValueError("Disallowed upstream host")\nresponse = httpx.get(target_url, follow_redirects=False, timeout=10.0)',
        )

    if rule_id == "redirect-from-request":
        return (
            f"Restrict redirect targets at {file}:{line} to relative paths starting with a single '/' on an explicit "
            "route allow-list. Rejecting external schemes, hosts, and '//' protocol-relative URLs prevents open-redirect "
            "phishing and token leakage.",
            "python",
            'from urllib.parse import urlsplit\n\nparsed = urlsplit(next_path)\nif parsed.scheme or parsed.netloc or not next_path.startswith("/") or next_path.startswith("//"):\n    next_path = "/dashboard"\nreturn redirect(next_path)',
        )

    if rule_id == "weak-password-hash":
        why = (
            f"Replace MD5/SHA-1 password hashing at {file}:{line} with Argon2id or bcrypt. Memory-hard, salted "
            "password hashes make offline GPU brute-force recovery orders of magnitude slower if digests leak."
        )
        if ext in {"js", "ts", "tsx", "jsx"}:
            return why, "javascript", 'import crypto from "node:crypto";\n\nconst salt = crypto.randomBytes(16);\nconst derived = crypto.scryptSync(password, salt, 64);'
        return why, "python", "from argon2 import PasswordHasher\n\nph = PasswordHasher()\npassword_hash = ph.hash(password)"

    if rule_id == "weak-token-random":
        why = (
            f"Generate tokens and session secrets at {file}:{line} with the operating system CSPRNG instead of "
            "random/Math.random. Cryptographic randomness prevents observers from reconstructing generator state "
            "to predict other users' tokens."
        )
        if ext in {"js", "ts", "tsx", "jsx"}:
            return why, "javascript", 'import crypto from "node:crypto";\n\nconst token = crypto.randomBytes(32).toString("base64url");'
        return why, "python", "import secrets\n\ntoken = secrets.token_urlsafe(32)"

    if rule_id == "weak-cipher":
        why = (
            f"Replace the deprecated or unauthenticated cipher at {file}:{line} with AES-256-GCM using a fresh "
            "12-byte random nonce per message. AEAD encryption hides repeated block patterns and verifies an "
            "authentication tag on decryption so tampered ciphertexts are rejected."
        )
        if ext in {"js", "ts", "tsx", "jsx"}:
            return (
                why,
                "javascript",
                'import crypto from "node:crypto";\n\nconst iv = crypto.randomBytes(12);\nconst cipher = crypto.createCipheriv("aes-256-gcm", key, iv);\nconst ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);\nconst tag = cipher.getAuthTag();',
            )
        return (
            why,
            "python",
            "import os\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\nnonce = os.urandom(12)\nciphertext = AESGCM(key).encrypt(nonce, plaintext, associated_data=None)",
        )

    if rule_id == "jwt-verify-disabled":
        why = (
            f"Enforce JWT cryptographic signature verification with an explicit non-'none' algorithm allow-list at "
            f"{file}:{line}. Verifying the signature against the trusted key ensures forged or unsigned claims are rejected."
        )
        if ext in {"js", "ts", "tsx", "jsx"}:
            return why, "javascript", 'const claims = jwt.verify(token, verificationKey, { algorithms: ["RS256"] });'
        return why, "python", 'claims = jwt.decode(token, verification_key, algorithms=["RS256"], options={"verify_signature": True})'

    if rule_id == "cookie-flag-disabled":
        why = (
            f"Set HttpOnly, Secure, and SameSite on the cookie at {file}:{line}. Secure prevents transmission over "
            "cleartext HTTP, and HttpOnly blocks page JavaScript from reading the cookie via document.cookie."
        )
        if ext in {"js", "ts", "tsx", "jsx"}:
            return why, "javascript", 'res.cookie("session", sessionId, { httpOnly: true, secure: true, sameSite: "lax", path: "/" });'
        return why, "python", 'response.set_cookie("session", session_id, httponly=True, secure=True, samesite="Lax")'

    if rule_id == "csrf-disabled":
        why = (
            f"Remove the CSRF exemption/disablement at {file}:{line} so state-changing requests require a valid "
            "anti-CSRF token bound to the user's session. Enforcing CSRF validation prevents third-party sites from "
            "forging authenticated POST/PUT/DELETE requests."
        )
        if ext in {"js", "ts", "tsx", "jsx"}:
            return why, "javascript", "// Keep CSRF middleware enabled on state-changing routes:\napp.post(\"/api/account\", csrfProtection, updateAccountHandler);"
        return why, "python", "# Remove @csrf_exempt and keep WTF_CSRF_ENABLED = True:\nWTF_CSRF_ENABLED = True"

    if rule_id == "request-body-expanded":
        why = (
            f"Extract only explicitly allow-listed user-editable fields from the request payload at {file}:{line} "
            "instead of expanding the raw body into the model. Explicit field binding prevents mass-assignment of "
            "internal role, admin, or ownership columns."
        )
        if ext in {"js", "ts", "tsx", "jsx"}:
            return why, "javascript", "const { displayName, email } = req.body;\nawait User.update({ displayName, email }, { where: { id: currentUserId } });"
        return why, "python", 'ALLOWED_FIELDS = ("display_name", "email")\npayload = request.get_json() or {}\nsafe_fields = {k: payload[k] for k in ALLOWED_FIELDS if k in payload}\nrecord = Model(**safe_fields)'

    if rule_id == "rate-limit-disabled":
        why = (
            f"Re-enable request rate limiting with a non-zero threshold at {file}:{line}. Bounding per-IP and "
            "per-account request rates throttles automated credential stuffing and protects worker capacity."
        )
        if ext in {"js", "ts", "tsx", "jsx"}:
            return why, "javascript", "const authLimiter = rateLimit({ windowMs: 60_000, max: 10, standardHeaders: true });\napp.post(\"/login\", authLimiter, loginHandler);"
        return why, "python", 'RATELIMIT_ENABLED = True\n\n@limiter.limit("10 per minute")\ndef login():\n    ...'

    if rule_id == "security-header-disabled":
        why = (
            f"Restore explicit host validation and browser security headers at {file}:{line}. Explicit ALLOWED_HOSTS "
            "and active CSP/HSTS/frame/secure-cookie settings prevent Host-header poisoning, clickjacking, and cleartext downgrades."
        )
        if "ALLOWED_HOSTS" in snippet:
            return why, "python", 'ALLOWED_HOSTS = ["app.example.com", "api.example.com"]'
        if ext in {"js", "ts", "tsx", "jsx"}:
            return why, "javascript", "app.use(helmet());"
        return why, "python", "SECURE_SSL_REDIRECT = True\nSESSION_COOKIE_SECURE = True\nCSRF_COOKIE_SECURE = True"

    if rule_id == "logging-disabled":
        return (
            f"Keep the logger enabled at {file}:{line} and control verbosity with log levels (such as INFO or WARNING) "
            "rather than disabling logging altogether. Active audit logging preserves authentication and error records "
            "needed for incident detection.",
            "python",
            "import logging\n\nlogger.disabled = False\nlogger.setLevel(logging.INFO)",
        )

    if rule_id == "dependency-unpinned":
        pkg_m = re.match(r"^\s*([A-Za-z0-9._-]+)", snippet)
        pkg = pkg_m.group(1) if pkg_m else "package-name"
        why = (
            f"Pin {pkg} to a reviewed exact version in {file}:{line} and commit the corresponding lockfile. "
            "Exact version pins make builds reproducible and prevent unreviewed upstream releases from installing automatically."
        )
        if file.endswith("package.json") or file.endswith("composer.json"):
            return why, "json", f'"{pkg}": "1.2.3"'
        return why, "text", f"{pkg}==1.2.3"

    if rule_id in {"dependency-cleartext", "install-verification-disabled"}:
        fixed_line = re.sub(r"http://", "https://", snippet, flags=re.IGNORECASE)
        fixed_line = re.sub(r"\s*--trusted-host\s+\S+", "", fixed_line, flags=re.IGNORECASE)
        fixed_line = re.sub(r"\s+(?:-k|--insecure|--no-check-certificate)\b", "", fixed_line, flags=re.IGNORECASE)
        fixed_line = re.sub(r"strict-ssl\s*=\s*false", "strict-ssl=true", fixed_line, flags=re.IGNORECASE)
        fixed_line = re.sub(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?", "", fixed_line, flags=re.IGNORECASE).strip()
        return (
            f"Fetch packages strictly over verified HTTPS at {file}:{line} and remove TLS-bypass flags. "
            "Verified TLS authenticates the package registry and prevents in-transit tampering during builds.",
            "sh",
            fixed_line or "python -m pip install --require-hashes -r requirements.txt",
        )

    if rule_id == "ca-bundle-missing":
        return (
            f"Point the certificate setting at {file}:{line} to a CA bundle file committed inside the repository "
            "(or remove the override so the OS/system trust store is used). Validating against an existing bundle "
            "prevents runtime TLS failures without weakening certificate checks.",
            "dockerfile",
            "# Option 1: use the system trust store by removing the broken relative path.\n"
            "# Option 2: copy the internal CA bundle into the image and reference its absolute path:\n"
            "COPY certs/internal-ca.pem /etc/ssl/certs/internal-ca.pem\n"
            "ENV SSL_CERT_FILE=/etc/ssl/certs/internal-ca.pem",
        )

    if rule_id == "piped-download":
        return (
            f"Replace the piped shell download at {file}:{line} with a two-step download and SHA-256 checksum "
            "verification before executing the script. Verifying a pinned cryptographic digest ensures tampered or "
            "truncated responses never execute.",
            "bash",
            'curl -fsSL https://example.com/install.sh -o /tmp/install.sh\n'
            'echo "<expected_sha256_hex>  /tmp/install.sh" | sha256sum --check --strict\n'
            'sh /tmp/install.sh\n'
            'rm -f /tmp/install.sh',
        )

    if rule_id == "workflow-permissions-wide":
        return (
            f"Replace pull_request_target or write-all in {file}:{line} with pull_request and minimal job-scoped "
            "GITHUB_TOKEN permissions. Least-privilege permissions prevent untrusted pull requests or third-party "
            "steps from modifying repository contents or reading secrets.",
            "yaml",
            "on:\n  pull_request:\n\npermissions:\n  contents: read",
        )

    if rule_id == "deploy-forwarded-header":
        return (
            f"Overwrite X-Forwarded-For from the trusted connection address ($remote_addr) in {file}:{line} instead "
            "of copying $http_x_forwarded_for from untrusted clients. Binding client IP headers at the edge prevents "
            "callers from spoofing source IPs to bypass rate limits or audit logs.",
            "nginx",
            "proxy_set_header X-Real-IP $remote_addr;\nproxy_set_header X-Forwarded-For $remote_addr;\nproxy_set_header X-Forwarded-Proto $scheme;",
        )

    if rule_id == "deploy-admin-exposed":
        return (
            f"Bind administrative and database ports in {file}:{line} to loopback or private VPC CIDRs rather than "
            "0.0.0.0/0 or ::/0. Keeping management and database listeners off the public internet blocks automated "
            "scanning and credential brute-forcing.",
            "yaml",
            "# Bind container/service port to loopback or private subnet only:\nports:\n  - \"127.0.0.1:5432:5432\"",
        )

    if rule_id == "deploy-listener-cleartext":
        return (
            "Terminate TLS on port 443 and redirect port 80 HTTP requests immediately with 301 to HTTPS so credentials "
            "and session cookies never traverse the network in cleartext.",
            "nginx",
            "server {\n    listen 80;\n    return 301 https://$host$request_uri;\n}",
        )

    if rule_id == "deploy-hsts-missing":
        return (
            "Send Strict-Transport-Security on HTTPS responses so browsers automatically upgrade future requests to "
            "HTTPS without allowing an initial cleartext HTTP hop.",
            "nginx",
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
        )

    if rule_id == "deploy-content-type-options":
        return (
            "Send X-Content-Type-Options: nosniff on HTTP responses so browsers honor the declared Content-Type and "
            "refuse to MIME-sniff responses into executable HTML or JavaScript.",
            "nginx",
            'add_header X-Content-Type-Options "nosniff" always;',
        )

    if rule_id == "deploy-frame-options":
        return (
            "Send Content-Security-Policy frame-ancestors (and X-Frame-Options: DENY) so third-party origins cannot "
            "embed authenticated pages inside clickjacking iframes.",
            "nginx",
            'add_header Content-Security-Policy "frame-ancestors \'none\'" always;\nadd_header X-Frame-Options "DENY" always;',
        )

    if rule_id == "deploy-cookie-flags":
        return (
            "Ensure all session cookies emitted at the application or proxy tier include Secure, HttpOnly, and "
            "SameSite attributes so cookies are restricted to HTTPS and hidden from page scripts.",
            "http",
            "Set-Cookie: session=<opaque_id>; Path=/; Secure; HttpOnly; SameSite=Lax",
        )

    if rule_id == "deploy-waf-unattached":
        return (
            "Attach a managed WAF ACL to the public load balancer or ingress and enable request logging to filter "
            "volumetric L7 floods and common exploit traffic at the edge.",
            "hcl",
            "resource \"aws_wafv2_web_acl_association\" \"edge\" {\n  resource_arn = aws_lb.public.arn\n  web_acl_arn  = aws_wafv2_web_acl.main.arn\n}",
        )

    if rule_id == "deploy-origin-public":
        return (
            "Place the application origin in a private subnet or restrict its security group so traffic enters "
            "exclusively through the TLS-terminating reverse proxy or load balancer.",
            "hcl",
            "ingress {\n  from_port       = 8080\n  to_port         = 8080\n  protocol        = \"tcp\"\n  security_groups = [aws_security_group.alb.id]\n}",
        )

    return None
