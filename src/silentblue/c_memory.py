"""Deterministic C/C++ memory-safety checks.

Line and short-window heuristics for unsafe libc sinks, stack buffers paired
with larger literal write lengths (including common I2C/SPI/HAL block reads),
and scalar locals used before assignment. Not a full C analyzer: size and
flow are only compared when both are visible in the file text.
"""

from __future__ import annotations

import re

from silentblue.catalog import rule_context
from silentblue.models import Finding
from silentblue.redact import redact

_C_LANGS = frozenset({"c", "cpp"})

_UNSAFE_LIBC = re.compile(
    r"""(?x)
    \b(?:
        gets\s*\(
      | strcpy\s*\(
      | strcat\s*\(
      | sprintf\s*\(
      | vsprintf\s*\(
      | scanf\s*\(\s*"[^"]*%s
      | fscanf\s*\([^,]+,\s*"[^"]*%s
      | sscanf\s*\([^,]+,\s*"[^"]*%s
      | scanf\s*\(\s*"[^"]*%\[\^
      | fscanf\s*\([^,]+,\s*"[^"]*%\[\^
      | sscanf\s*\([^,]+,\s*"[^"]*%\[\^
    )
    """
)
_FORMAT_STRING = re.compile(
    r"""(?x)
    \b(?:printf|syslog|warn|warnx|err)\s*\(\s*(?P<a>[A-Za-z_]\w*)\s*(?:,|\))
    | \b(?:fprintf|sprintf)\s*\(\s*[^,\)]+,\s*(?P<b>[A-Za-z_]\w*)\s*(?:,|\))
    | \bsnprintf\s*\(\s*[^,\)]+,\s*[^,\)]+,\s*(?P<c>[A-Za-z_]\w*)\s*(?:,|\))
    """
)
_STACK_BUF = re.compile(
    r"""(?x)
    \b(?:
        char|unsigned\s+char|signed\s+char|uint8_t|int8_t|BYTE|UCHAR|byte
    )\s+
    (?P<name>[A-Za-z_]\w*)
    \s*\[\s*(?P<size>\d+)\s*\]
    """
)
_WRITE_CALL = re.compile(
    r"""(?ix)
    \b(?P<api>
        memcpy|memmove|strncpy|strncat|read|fread|recv|recvfrom|
        i2c_read(?:_block|_bytes)?|i2c_smbus_read_i2c_block_data|
        i2c_smbus_read_block_data|i2cdev_read|i2c_master_read|
        spi_read(?:_block)?|spi_receive|HAL_I2C_Mem_Read|HAL_I2C_Master_Receive|
        HAL_SPI_Receive|Wire\.requestFrom|Wire\.readBytes|
        twi_readFrom|fake_i2c_block_read|i2c_block_read
    )\s*\((?P<args>[^;]{0,240})\)
    """
)
_SCALAR_DECL = re.compile(
    r"""(?x)
    ^\s*(?:(?:static|const|volatile|register|auto)\s+)*
    (?P<type>
        (?:unsigned|signed)\s+(?:char|short|int|long(?:\s+long)?)
      | long(?:\s+long)?
      | short
      | int
      | char
      | size_t|ssize_t|ptrdiff_t|uintptr_t|intptr_t
      | uint(?:8|16|32|64)_t|int(?:8|16|32|64)_t
      | BOOL|BOOLEAN|DWORD|WORD|BYTE
    )
    \s+(?P<name>[A-Za-z_]\w*)\s*;
    \s*(?://.*)?$
    """
)
_ASSIGN = re.compile(r"(?P<name>[A-Za-z_]\w*)\s*(?:\+\+|--|[-+*/%&|^]?=)")
_USE = re.compile(r"\b(?P<name>[A-Za-z_]\w*)\b")
_SKIP_USE = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "return",
        "sizeof",
        "typeof",
        "case",
        "break",
        "continue",
        "goto",
        "else",
        "do",
        "sizeof",
    }
)

_UNSAFE_REPAIR = (
    "Replace gets/strcpy/strcat/sprintf/scanf %s with bounded APIs: "
    "fgets, strncpy or memcpy with an explicit length check, snprintf, "
    "and width-limited scanf conversions such as %31s. Reject or truncate "
    "input that does not fit the destination."
)
_FORMAT_REPAIR = (
    "Pass a fixed format string as the first argument (for example printf(\"%s\", msg)). "
    "Never pass a caller-controlled buffer as the format string."
)
_OVERFLOW_REPAIR = (
    "Size the destination to the maximum transfer, or pass min(sizeof(buf), requested) "
    "as the length. Check the API return value and never write past the array bound. "
    "For I2C/SPI block reads, validate the device length against the buffer before the call."
)
_UNINIT_REPAIR = (
    "Initialize the local at declaration (for example `long value = 0;`) or assign "
    "a definite value on every path before the first read. Prefer compiler warnings "
    "(-Wuninitialized / -Wsometimes-uninitialized) in the build."
)


def c_memory_findings(path: str, language: str, text: str) -> list[Finding]:
    """Return memory-safety gaps for one C or C++ translation unit."""

    if language not in _C_LANGS:
        return []
    lines = text.splitlines()
    hits: list[Finding] = []
    hits.extend(_unsafe_libc(path, lines))
    hits.extend(_format_strings(path, lines))
    hits.extend(_buffer_overflows(path, lines))
    hits.extend(_uninitialized_use(path, lines))
    return hits


def mention_patterns() -> dict[str, tuple[re.Pattern[str], ...]]:
    return {
        "unsafe-libc": (_UNSAFE_LIBC,),
        "format-string": (_FORMAT_STRING,),
        "buffer-overflow-risk": (_WRITE_CALL, _STACK_BUF),
        "uninitialized-local": (_SCALAR_DECL,),
    }


def _unsafe_libc(path: str, lines: list[str]) -> list[Finding]:
    hits: list[Finding] = []
    for number, line in enumerate(lines, start=1):
        if _is_comment(line) or _UNSAFE_LIBC.search(line) is None:
            continue
        hits.append(
            _hit(
                path,
                number,
                line,
                rule_id="unsafe-libc",
                severity="high",
                title="Unbounded C string or scan sink",
                description=(
                    "A C library call copies or scans into a destination without a "
                    "bound that the compiler can enforce (gets, strcpy, strcat, sprintf, or %s scanf)."
                ),
                remediation=_UNSAFE_REPAIR,
                confidence=0.85,
            )
        )
    return hits


def _format_strings(path: str, lines: list[str]) -> list[Finding]:
    hits: list[Finding] = []
    for number, line in enumerate(lines, start=1):
        if _is_comment(line) or _FORMAT_STRING.search(line) is None:
            continue
        hits.append(
            _hit(
                path,
                number,
                line,
                rule_id="format-string",
                severity="high",
                title="Format string from a variable",
                description=(
                    "A printf-family call uses a non-literal format argument, which can let "
                    "caller-controlled data interpret %n/%s directives."
                ),
                remediation=_FORMAT_REPAIR,
                confidence=0.75,
            )
        )
    return hits


def _buffer_overflows(path: str, lines: list[str]) -> list[Finding]:
    buffers: dict[str, tuple[int, int]] = {}
    for number, line in enumerate(lines, start=1):
        if _is_comment(line):
            continue
        for match in _STACK_BUF.finditer(line):
            buffers[match.group("name")] = (number, int(match.group("size")))
    hits: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for number, line in enumerate(lines, start=1):
        if _is_comment(line):
            continue
        for match in _WRITE_CALL.finditer(line):
            args = match.group("args")
            api = match.group("api")
            length = _literal_length(args)
            if length is None:
                continue
            for name, (decl_line, size) in buffers.items():
                if name not in args:
                    continue
                if length <= size:
                    continue
                key = (name, number)
                if key in seen:
                    continue
                seen.add(key)
                hits.append(
                    _hit(
                        path,
                        number,
                        line,
                        rule_id="buffer-overflow-risk",
                        severity="high",
                        title="Write length exceeds stack buffer",
                        description=(
                            f"{api} writes {length} bytes into `{name}` declared with "
                            f"size {size} at line {decl_line}."
                        ),
                        remediation=_OVERFLOW_REPAIR,
                        confidence=0.8,
                    )
                )
    return hits


def _uninitialized_use(path: str, lines: list[str]) -> list[Finding]:
    """Flag a scalar local used as an rvalue before any assignment in the file window."""

    pending: dict[str, int] = {}
    hits: list[Finding] = []
    seen: set[str] = set()
    for number, line in enumerate(lines, start=1):
        if _is_comment(line):
            continue
        decl = _SCALAR_DECL.match(line)
        if decl is not None:
            pending[decl.group("name")] = number
            continue
        for match in _ASSIGN.finditer(line):
            pending.pop(match.group("name"), None)
        # Strip assignments so the LHS is not treated as a use.
        probe = _ASSIGN.sub(" ", line)
        for match in _USE.finditer(probe):
            name = match.group("name")
            if name in _SKIP_USE or name not in pending:
                continue
            if name in seen:
                continue
            # Declaration-only identifiers in cast/sizeof stay quiet when not a value use.
            if re.search(rf"\bsizeof\s*\(\s*{re.escape(name)}\s*\)", line):
                continue
            seen.add(name)
            decl_line = pending[name]
            hits.append(
                _hit(
                    path,
                    number,
                    line,
                    rule_id="uninitialized-local",
                    severity="medium",
                    title="Local used before initialization",
                    description=(
                        f"`{name}` is declared without an initializer at line {decl_line} "
                        "and is read before any assignment in this file."
                    ),
                    remediation=_UNINIT_REPAIR,
                    confidence=0.65,
                    verdict="inconclusive",
                )
            )
    return hits


def _literal_length(args: str) -> int | None:
    # Prefer trailing numeric literals commonly used as byte counts.
    numbers = [int(item) for item in re.findall(r"(?<![\w.])(\d+)(?![\w.])", args)]
    if not numbers:
        return None
    # Ignore tiny flags (0/1) when a larger length is present.
    candidates = [n for n in numbers if n >= 2]
    if not candidates:
        return None
    return max(candidates)


def _is_comment(line: str) -> bool:
    stripped = line.strip()
    return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")


def _hit(
    path: str,
    number: int,
    line: str,
    *,
    rule_id: str,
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
        control_family="memory-safety",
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
