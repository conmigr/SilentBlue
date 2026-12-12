"""Repository boundary checks and warning-safe Python AST parsing."""

from __future__ import annotations

import ast
import os
import warnings
from pathlib import Path


_REPARSE_POINT = 0x400


def is_reparse_point(path: Path) -> bool:
    """Return True for symlinks and other links, including Windows junctions."""

    try:
        if path.is_symlink():
            return True
        attributes = getattr(path.lstat(), "st_file_attributes", 0)
    except OSError:
        return False
    return bool(attributes & _REPARSE_POINT)


def is_within(root: Path, candidate: Path) -> bool:
    """Return True when ``candidate`` resolves to ``root`` or a path inside it."""

    try:
        root_resolved = root.resolve()
        candidate_resolved = candidate.resolve()
    except OSError:
        return False
    root_key = os.path.normcase(os.path.normpath(str(root_resolved)))
    candidate_key = os.path.normcase(os.path.normpath(str(candidate_resolved)))
    if candidate_key == root_key:
        return True
    prefix = root_key.rstrip("\\/") + os.sep
    return candidate_key.startswith(prefix)


def parse_python_ast(source: str, filename: str = "<source>") -> ast.Module | None:
    """Parse untrusted repository Python code without emitting SyntaxWarning."""

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        try:
            return ast.parse(source, filename=filename)
        except (SyntaxError, ValueError):
            return None
