"""Whole-app access-control corpus. Each vulnerable app has a fixed twin."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from silentblue.access import ACCESS_RULES, LEGACY_IDOR
from silentblue.detectors import detect
from silentblue.models import ScopeConfig
from silentblue.reach import apply_reach, product_gap
from silentblue.scope import collect_scope

_CORPUS = Path(__file__).resolve().parent / "fixtures" / "access" / "corpus.txt"
_CHOICE = re.compile(r"\[\[(.*?)>>>(.*?)\]\]", re.S)
_PAD = "".join(f"CONSTANT_{i} = 'filler value number {i} for a long module'\n" for i in range(220))


def load_cases() -> list[tuple[str, set[str], dict[str, str]]]:
    cases = []
    for block in re.split(r"(?m)^=== ", _CORPUS.read_text(encoding="utf-8"))[1:]:
        head, _, body = block.partition("\n")
        name, _, rules = head.partition("|")
        expected = {r.strip() for r in rules.split(",") if r.strip()}
        parts = re.split(r"(?m)^--- (.+)$", body.replace("@@PAD@@", _PAD))
        files = {parts[i].strip(): parts[i + 1].lstrip("\n") for i in range(1, len(parts), 2)}
        for variant, group, want in (("", 1, expected), ("-fixed", 2, set())):
            if variant and not _CHOICE.search(body):
                continue
            cases.append((name.strip() + variant, want, {p: _CHOICE.sub(lambda m: m.group(group), t) for p, t in files.items()}))
    return cases


def write_app(root: Path, files: dict[str, str]):
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return collect_scope(root, ScopeConfig())


CASES = load_cases()


@pytest.mark.parametrize(("name", "expected", "files"), CASES, ids=[c[0] for c in CASES])
def test_access_case(tmp_path, name, expected, files):
    for path, text in files.items():
        if path.endswith(".py"):
            ast.parse(text)
    scope = write_app(tmp_path, files)
    findings, _ = detect(tmp_path, scope)
    kept, _ = apply_reach(tmp_path, findings, [f.path for f in scope.files], scope=scope)
    hits = [f for f in kept if f.rule_id in ACCESS_RULES or f.rule_id == LEGACY_IDOR]
    assert {f.rule_id for f in hits} == expected, [(f.rule_id, f.file, f.line, f.description) for f in hits]
    for f in hits:
        assert product_gap(f), f
        assert "Request path:" in f.description or f.rule_id == "auth-fails-open"
