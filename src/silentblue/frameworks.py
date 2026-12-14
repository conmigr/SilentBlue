"""Framework controls-off flags, IDOR seeds, and crypto hygiene heuristics."""

from __future__ import annotations

import re

from silentblue.catalog import rule_context
from silentblue.models import Finding
from silentblue.redact import redact

_IDOR_LOAD = re.compile(
    r"""(?ix)
    get_object_or_404\s*\(
    | \.objects\.(?:get|filter)\s*\(\s*(?:id|pk)\s*=
    | findById\s*\(
    | find_by_id\s*\(
    | findOne\s*\(\s*\{\s*_(?:id|Id)
    | \.find\s*\(\s*(?:req\.params|request\.(?:args|GET|params)|params\[)
    | Repository\.\w*find\w*\s*\(
    """
)
_IDOR_REQUEST = re.compile(
    r"(?i)request\.(?:args|GET|POST|params|json|data)|req\.(?:params|query|body)|params\["
)
_OWNER = re.compile(
    r"(?i)\b(?:owner|user_id|current_user|request\.user|req\.user|auth\.uid|created_by|"
    r"organization_id|account_id|tenant_id|belongs_to|authorize|permission|can\s*\()\b"
)
_FRAMEWORK_OFF = re.compile(
    r"""(?ix)
    PERMISSION_CLASSES\s*=\s*\[\s*\]
    | @permission_classes\s*\(\s*\[\s*\]\s*\)
    | authentication_classes\s*=\s*\[\s*\]
    | @authentication_classes\s*\(\s*\[\s*\]\s*\)
    | permitAll\s*\(
    | authorizeHttpRequests\s*\([^)]*permitAll
    | http\.authorizeRequests\s*\([^)]*permitAll
    | skip_before_action\s+:(?:authenticate|verify_authenticity_token)\b
    | protect_from_forgery\s+with:\s*:null_session
    | \$fillable\s*=\s*\[\s*['\"]?\*
    | \$guarded\s*=\s*\[\s*\]
    | \[AllowAnonymous\]
    | DisableRequestSizeLimit
    | ValidateAntiForgeryToken\s*=\s*false
    """
)
_COMPARE = re.compile(
    r"""(?ix)
    \b(?:password|passwd|secret|token|api[_-]?key|signature|digest|hash)\b
    \s*(?:==|!=)
    |
    (?:==|!=)\s*\b(?:password|passwd|secret|token|api[_-]?key|signature|digest|hash)\b
    |
    \b(?:password|passwd|secret|token)\b\s*(?:===|!==)\s*
    |
    \.equals\s*\(\s*(?:password|passwd|secret|token)\b
    """
)
_COMPARE_SAFE = re.compile(
    r"(?i)compare_digest|timingSafeEqual|MessageDigest\.isEqual|CryptographicOperations\.FixedTimeEquals|"
    r"hash_equals|hmac\.compare"
)
# Integrity fingerprints, display ids, and NLP token=="literal" checks are not secret compares.
_COMPARE_NOISE = re.compile(
    r"""(?ix)
    \b\w*(?:_digest|_hash|_fingerprint)\b
    | \b(?:case_id|tool_version)\b
    | \btoken\s*(?:==|!=|===|!==)\s*['\"]
    | ['\"][^'\"]*['\"]\s*(?:==|!=|===|!==)\s*token\b
    """
)
_STATIC_IV = re.compile(
    r"""(?ix)
    \b(?:iv|nonce|init[_-]?vector)\b\s*=\s*
    (?:
        b?['\"](?:\\x00){4,}
      | b?['\"]0{8,}
      | bytes\(\s*\d+\s*\)
      | \[\s*0(?:\s*,\s*0){3,}\s*\]
    )
    """
)
_JWT_ALG = re.compile(
    r"""(?ix)
    jwt\.(?:decode|verify)\s*\([^;]{0,200}
    algorithms\s*=\s*\[[^\]]*(?:HS256|HS384|HS512)[^\]]*\]
    [^;]{0,120}
    (?:public|PUBLIC|RSA|rsa|PEM|-----BEGIN)
    """
)

_IDOR_REPAIR = (
    "Load the object, then compare its owner (or tenant) to the authenticated caller before "
    "returning or mutating it. Reject the request when they do not match."
)
_FRAMEWORK_REPAIR = (
    "Restore authentication and authorization defaults for the route or controller. "
    "Use an explicit permission/role allow-list; do not leave empty permission classes, "
    "permitAll, skip_before_action :authenticate, $fillable=['*'], or AllowAnonymous on "
    "sensitive endpoints."
)
_COMPARE_REPAIR = (
    "Compare secrets with a constant-time helper such as hmac.compare_digest, "
    "secrets.compare_digest, crypto.timingSafeEqual, or hash_equals. Do not use == on password or token values."
)
_IV_REPAIR = (
    "Generate a fresh random IV/nonce per encryption (os.urandom / secrets.token_bytes) and "
    "transmit it with the ciphertext. Never reuse a fixed all-zero IV."
)
_JWT_REPAIR = (
    "Pin the algorithm to the key type: HS* with a shared secret, RS*/ES* with a public key. "
    "Do not accept HMAC algorithms when verifying with an asymmetric public key."
)


def framework_findings(path: str, number: int, line: str, text: str = "") -> list[Finding]:
    """Line and short-window framework / crypto / IDOR gaps."""

    hits: list[Finding] = []
    if _FRAMEWORK_OFF.search(line):
        hits.append(
            _hit(
                path,
                number,
                line,
                "framework-authz-disabled",
                "access-control",
                "high",
                "Framework authorization disabled",
                "A framework setting disables authentication or authorization for a route or controller.",
                _FRAMEWORK_REPAIR,
                0.8,
            )
        )
    if (
        _COMPARE.search(line)
        and _COMPARE_SAFE.search(line) is None
        and _COMPARE_NOISE.search(line) is None
    ):
        hits.append(
            _hit(
                path,
                number,
                line,
                "non-constant-time-compare",
                "cryptography",
                "medium",
                "Secret compared without constant-time helper",
                "A password, token, or secret is compared with ==/equals instead of a constant-time helper.",
                _COMPARE_REPAIR,
                0.7,
            )
        )
    if _STATIC_IV.search(line):
        hits.append(
            _hit(
                path,
                number,
                line,
                "static-crypto-iv",
                "cryptography",
                "medium",
                "Fixed IV or nonce for encryption",
                "An IV/nonce is a fixed zeroed value instead of a per-message random value.",
                _IV_REPAIR,
                0.8,
            )
        )
    if _JWT_ALG.search(line):
        hits.append(
            _hit(
                path,
                number,
                line,
                "jwt-alg-key-mismatch",
                "authentication",
                "high",
                "JWT HMAC algorithm with public key material",
                "A JWT verify/decode call lists an HMAC algorithm alongside public/RSA key material.",
                _JWT_REPAIR,
                0.65,
                verdict="inconclusive",
            )
        )
    if text and _IDOR_LOAD.search(line) and _IDOR_REQUEST.search(line):
        if not _owner_nearby(text, number):
            hits.append(
                _hit(
                    path,
                    number,
                    line,
                    "object-id-without-owner",
                    "access-control",
                    "medium",
                    "Object loaded by request id without owner check",
                    "A record is loaded using an id from the request and no owner/tenant comparison is visible nearby.",
                    _IDOR_REPAIR,
                    0.55,
                    verdict="inconclusive",
                )
            )
    return hits


def mention_patterns() -> dict[str, tuple[re.Pattern[str], ...]]:
    return {
        "framework-authz-disabled": (_FRAMEWORK_OFF,),
        "object-id-without-owner": (_IDOR_LOAD,),
        "non-constant-time-compare": (_COMPARE,),
        "static-crypto-iv": (_STATIC_IV,),
        "jwt-alg-key-mismatch": (_JWT_ALG,),
    }


def _owner_nearby(text: str, number: int, radius: int = 12) -> bool:
    lines = text.splitlines()
    start = max(0, number - 1 - radius)
    end = min(len(lines), number - 1 + radius + 1)
    window = "\n".join(lines[start:end])
    return _OWNER.search(window) is not None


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
    verdict: str = "detector",
) -> Finding:
    snippet = redact(line.strip())
    if len(snippet) > 240:
        snippet = snippet[:240]
    ctx = rule_context(rule_id, verdict=verdict)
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
        verdict=verdict,  # type: ignore[arg-type]
    )
