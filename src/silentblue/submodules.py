"""Git submodule paths under the scanned repository root.

Silent Blue never clones or leaves the top-level root. Initialized submodule
working trees are ordinary directories and are already walked by ``collect_scope``.
This module names those paths from ``.gitmodules``, reports missing checkouts,
and expands assess review lists when a submodule pointer changes.
"""

from __future__ import annotations

import configparser
import re
from pathlib import Path

from silentblue.paths import is_reparse_point, is_within

_PATH_LINE = re.compile(r"(?m)^\s*path\s*=\s*(.+?)\s*$")


def submodule_paths(repo: Path) -> list[str]:
    """Return portable submodule paths declared under ``repo``, including nested ones."""

    root = repo.resolve()
    found: list[str] = []
    seen: set[str] = set()
    _collect(root, root, found, seen, depth=0)
    return found


def classify_submodules(repo: Path, declared: list[str] | None = None) -> tuple[list[str], list[tuple[str, str]]]:
    """Split declared paths into initialized trees and gaps ``(path, reason)``."""

    root = repo.resolve()
    paths = declared if declared is not None else submodule_paths(root)
    ready: list[str] = []
    gaps: list[tuple[str, str]] = []
    for relative in paths:
        absolute = root / relative
        if not is_within(root, absolute) or is_reparse_point(absolute):
            gaps.append((relative, "submodule_outside_root"))
            continue
        if not absolute.exists():
            gaps.append((relative, "submodule_uninitialized"))
            continue
        if not absolute.is_dir():
            gaps.append((relative, "submodule_uninitialized"))
            continue
        if _has_source_tree(absolute):
            ready.append(relative)
        else:
            gaps.append((relative, "submodule_empty"))
    return ready, gaps


def expand_changed_paths(repo: Path, changed: list[str], allowed: set[str]) -> list[str]:
    """When a submodule gitlink changes, include every allowed source file under it."""

    declared = submodule_paths(repo)
    if not declared:
        return []
    prefixes = [path.rstrip("/") + "/" for path in declared]
    exact = set(declared)
    hit: set[str] = set()
    for path in changed:
        portable = path.replace("\\", "/").strip("/")
        if portable in exact:
            hit.add(portable)
            continue
        for prefix, name in zip(prefixes, declared):
            if portable.startswith(prefix):
                hit.add(name)
                break
    if not hit:
        return []
    expanded: list[str] = []
    for path in sorted(allowed):
        for name in hit:
            prefix = name.rstrip("/") + "/"
            if path == name or path.startswith(prefix):
                expanded.append(path)
                break
    return expanded


def _collect(root: Path, current: Path, found: list[str], seen: set[str], *, depth: int) -> None:
    if depth > 8:
        return
    gitmodules = current / ".gitmodules"
    if not gitmodules.is_file() or is_reparse_point(gitmodules) or not is_within(root, gitmodules):
        return
    for relative in _parse_gitmodules(root, current, gitmodules):
        if relative in seen:
            continue
        seen.add(relative)
        found.append(relative)
        child = root / relative
        if child.is_dir() and is_within(root, child) and not is_reparse_point(child):
            _collect(root, child, found, seen, depth=depth + 1)


def _parse_gitmodules(root: Path, base: Path, path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    # configparser needs a section; .gitmodules already has [submodule "..."]
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error:
        return _parse_gitmodules_loose(root, base, text)
    found: list[str] = []
    for section in parser.sections():
        if not section.lower().startswith("submodule"):
            continue
        raw = parser.get(section, "path", fallback="").strip().replace("\\", "/")
        portable = _normalize(root, base, raw)
        if portable:
            found.append(portable)
    return found


def _parse_gitmodules_loose(root: Path, base: Path, text: str) -> list[str]:
    found: list[str] = []
    for match in _PATH_LINE.finditer(text):
        portable = _normalize(root, base, match.group(1).strip().strip("\"'"))
        if portable:
            found.append(portable)
    return found


def _normalize(root: Path, base: Path, raw: str) -> str | None:
    if not raw or raw.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", raw):
        return None
    if ".." in Path(raw).parts:
        return None
    absolute = (base / raw).resolve()
    if not is_within(root, absolute):
        return None
    return absolute.relative_to(root).as_posix()


def _has_source_tree(directory: Path) -> bool:
    """True when the checkout has at least one non-metadata file."""

    try:
        for child in directory.iterdir():
            name = child.name
            if name in {".git", ".", ".."}:
                continue
            if child.is_file() or child.is_dir():
                return True
    except OSError:
        return False
    return False
