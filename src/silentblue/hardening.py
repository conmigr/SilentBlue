"""Phase-1 hardening checks: pollution, XXE, cookies, Docker, GitHub Actions."""

from __future__ import annotations

import re

from silentblue.catalog import rule_context
from silentblue.models import Finding
from silentblue.redact import redact

_PROTO = re.compile(
    r"""(?ix)
    (?:
        \.\s*__proto__
      | \[\s*['\"]__proto__['\"]\s*\]
    )
    \s*(?:\.\w+)?\s*=
    | constructor\s*\[\s*['\"]prototype['\"]
    | constructor\s*\.\s*prototype
    | \$\.extend\s*\(\s*true\s*,
    | (?:lodash|_)\s*\.\s*merge(?:Deep)?\s*\(
    | Object\s*\.\s*merge(?:Deep)?\s*\(
    | recursiveMerge\s*\(
    """
)
_PROTO_BODY = re.compile(r"(?i)req\.body|request\.(?:body|json|get_json)|params\[")
_XXE = re.compile(
    r"""(?ix)
    XMLParser\s*\([^)]*resolve_entities\s*=\s*True
    | etree\.XMLParser\s*\([^)]*resolve_entities\s*=\s*True
    | \blxml\.etree\.parse\s*\(
    | DocumentBuilderFactory
    | setExpandEntityReferences\s*\(\s*true
    | DtdProcessing\s*\.\s*Parse
    | XmlDocument\s*\(
    | XMLReader\s*\([^)]*FEATURE_SECURE_PROCESSING
    """
)
_XXE_SAFE = re.compile(
    r"(?i)defusedxml|FEATURE_SECURE_PROCESSING\s*,\s*true|setFeature\s*\([^)]*disallow-doctype-decl|"
    r"DtdProcessing\s*\.\s*Prohibit|resolve_entities\s*=\s*False"
)
_COOKIE = re.compile(r"(?i)(?:set_cookie|setCookie|\.cookie\s*\(|cookies\.set\s*\()")
_SESSION_COOKIE = re.compile(r"(?i)session|token|auth|jwt|sid")
_SAMESITE = re.compile(r"(?i)samesite")
_SAMESITE_NONE = re.compile(r"(?i)samesite\s*[:=]\s*['\"]?none")
_SECURE_TRUE = re.compile(r"(?i)secure\s*[:=]\s*(?:true|1|True)")
_DOCKER_USER_ROOT = re.compile(r"(?im)^\s*USER\s+root\s*$")
_COMPOSE_PRIV = re.compile(r"(?i)privileged\s*:\s*true")
_GHA_UNPINNED = re.compile(
    r"(?i)uses\s*:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@(?:main|master|HEAD)\b"
)
_GHA_WORKFLOW_RUN = re.compile(r"(?i)^\s*workflow_run\s*:")

_PROTO_REPAIR = (
    "Reject keys named __proto__, constructor, and prototype before merging. "
    "Prefer Object.create(null) maps or a schema allow-list. Do not deep-merge req.body into a shared object."
)
_XXE_REPAIR = (
    "Parse XML with a locked-down parser: defusedxml on Python, "
    "setFeature(disallow-doctype-decl) / FEATURE_SECURE_PROCESSING on Java, "
    "or DtdProcessing.Prohibit on .NET. Disable external entity resolution."
)
_COOKIE_REPAIR = (
    "Set HttpOnly and Secure true on the session cookie. Add SameSite=Strict or Lax. "
    "Do not set SameSite=None without Secure."
)
_DOCKER_REPAIR = (
    "Run the container as a non-root USER and keep privileged false. "
    "Drop capabilities and mount only the paths the process needs."
)
_GHA_REPAIR = (
    "Pin Actions to a full commit SHA (or a release tag that itself points at a SHA). "
    "Avoid workflow_run on untrusted artifacts unless the job is isolated and does not use pull_request secrets."
)


def hardening_findings(path: str, number: int, line: str) -> list[Finding]:
    """Line-level hardening gaps that sit outside the original coverage set."""

    hits: list[Finding] = []
    portable = path.replace("\\", "/")
    name = portable.rsplit("/", 1)[-1].lower()

    if _PROTO.search(line):
        # merge(...) alone is noisy; require body/taint or an explicit prototype write
        if "__proto__" in line or "constructor" in line.lower() or _PROTO_BODY.search(line):
            hits.append(
                _hit(
                    path,
                    number,
                    line,
                    "prototype-pollution",
                    "access-control",
                    "high",
                    "Prototype pollution sink",
                    "Untrusted input is merged into an object graph that can reach Object.prototype.",
                    _PROTO_REPAIR,
                    0.75,
                )
            )
    if _XXE.search(line) and _XXE_SAFE.search(line) is None:
        hits.append(
            _hit(
                path,
                number,
                line,
                "xxe-parser-unsafe",
                "injection",
                "high",
                "XML parser allows external entities",
                "An XML parser is configured in a way that can resolve external entities or DTDs.",
                _XXE_REPAIR,
                0.75,
            )
        )
    if _COOKIE.search(line) and _SESSION_COOKIE.search(line):
        if _SAMESITE_NONE.search(line) and not _SECURE_TRUE.search(line):
            hits.append(
                _hit(
                    path,
                    number,
                    line,
                    "cookie-flag-disabled",
                    "authentication",
                    "medium",
                    "Session cookie flag turned off",
                    "SameSite=None is set without Secure on a session cookie.",
                    _COOKIE_REPAIR,
                    0.8,
                )
            )
        elif not _SAMESITE.search(line):
            hits.append(
                _hit(
                    path,
                    number,
                    line,
                    "cookie-samesite-missing",
                    "authentication",
                    "medium",
                    "Session cookie missing SameSite",
                    "A session cookie is set without an explicit SameSite attribute.",
                    _COOKIE_REPAIR,
                    0.65,
                )
            )

    if name == "dockerfile" or name.startswith("dockerfile."):
        if _DOCKER_USER_ROOT.search(line):
            hits.append(
                _hit(
                    path,
                    number,
                    line,
                    "container-runs-as-root",
                    "configuration",
                    "medium",
                    "Container runs as root",
                    "The Dockerfile sets USER root for the running process.",
                    _DOCKER_REPAIR,
                    0.85,
                )
            )
    if name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"} or portable.endswith(
        "/docker-compose.yml"
    ):
        if _COMPOSE_PRIV.search(line):
            hits.append(
                _hit(
                    path,
                    number,
                    line,
                    "container-privileged",
                    "configuration",
                    "high",
                    "Container runs privileged",
                    "Compose enables privileged mode for a service.",
                    _DOCKER_REPAIR,
                    0.9,
                )
            )
    if "/.github/workflows/" in f"/{portable}/" or "/.github/workflows/" in f"/{portable}":
        if _GHA_UNPINNED.search(line):
            hits.append(
                _hit(
                    path,
                    number,
                    line,
                    "workflow-action-unpinned",
                    "supply-chain",
                    "medium",
                    "GitHub Action not pinned to a SHA",
                    "A workflow uses an Action at main/master/HEAD instead of a commit SHA.",
                    _GHA_REPAIR,
                    0.8,
                )
            )
        if _GHA_WORKFLOW_RUN.search(line):
            hits.append(
                _hit(
                    path,
                    number,
                    line,
                    "workflow-run-trigger",
                    "supply-chain",
                    "medium",
                    "workflow_run trigger on CI",
                    "A workflow is triggered by workflow_run, which can process artifacts from other workflows.",
                    _GHA_REPAIR,
                    0.7,
                )
            )
    return hits


def mention_patterns() -> dict[str, tuple[re.Pattern[str], ...]]:
    return {
        "prototype-pollution": (_PROTO,),
        "xxe-parser-unsafe": (_XXE,),
        "cookie-samesite-missing": (_COOKIE,),
        "container-runs-as-root": (_DOCKER_USER_ROOT,),
        "container-privileged": (_COMPOSE_PRIV,),
        "workflow-action-unpinned": (_GHA_UNPINNED,),
        "workflow-run-trigger": (_GHA_WORKFLOW_RUN,),
    }


def _hit(
    path: str,
    number: int,
    line: str,
    rule_id: str,
    family: str,
    severity: str,
    title: str,
    description: str,
    remediation: str,
    confidence: float,
) -> Finding:
    snippet = redact(line.strip())
    if len(snippet) > 240:
        snippet = snippet[:240]
    ctx = rule_context(rule_id)
    return Finding(
        rule_id=rule_id,
        control_family=family,
        severity=severity,  # type: ignore[arg-type]
        title=title,
        file=path,
        line=number,
        description=ctx.description if ctx is not None else description,
        remediation=remediation,
        snippet=snippet,
        confidence=confidence,
        verdict="detector",
    )
