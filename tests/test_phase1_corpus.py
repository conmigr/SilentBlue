"""Generalized regression corpora for Phase 1 and Phase 2 detectors.

Each directory under tests/fixtures/<name>/ holds specimen files and an
expectations.json list of {file, rules, optional path, note}. Adding a miss
means dropping a specimen and listing the expected rule ids.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from silentblue.detectors import detect
from silentblue.models import ScopedFile, ScopeResult
from silentblue.scope import EXT_LANG

_FIXTURES = Path(__file__).resolve().parent / "fixtures"
_CORPORA = (
    "c_memory",
    "request_routing",
    "prototype",
    "xxe",
    "gha_docker",
    "cookies",
    "idor",
    "frameworks",
    "crypto_v2",
)

_FAMILY_RULES = {
    "c_memory": None,  # filter by control_family below
    "request_routing": None,
    "prototype": {"prototype-pollution"},
    "xxe": {"xxe-parser-unsafe"},
    "gha_docker": {
        "container-runs-as-root",
        "container-privileged",
        "workflow-action-unpinned",
        "workflow-run-trigger",
    },
    "cookies": {"cookie-samesite-missing", "cookie-flag-disabled"},
    "idor": {"object-id-without-owner"},
    "frameworks": {"framework-authz-disabled"},
    "crypto_v2": {"non-constant-time-compare", "static-crypto-iv", "jwt-alg-key-mismatch"},
}


def _cases() -> list[tuple[str, dict]]:
    rows: list[tuple[str, dict]] = []
    for name in _CORPORA:
        expectations = json.loads((_FIXTURES / name / "expectations.json").read_text(encoding="utf-8"))
        for case in expectations:
            rows.append((name, case))
    return rows


def _language_for(relative: str) -> str:
    suffix = Path(relative).suffix.lower()
    if suffix in EXT_LANG:
        return EXT_LANG[suffix]
    name = Path(relative).name.lower()
    if name == "dockerfile" or name.startswith("dockerfile."):
        return "unknown"
    if name.endswith((".yml", ".yaml")):
        return "yaml"
    return "unknown"


def _found_rules(corpus: str, findings) -> set[str]:
    if corpus == "c_memory":
        return {item.rule_id for item in findings if item.control_family == "memory-safety"}
    if corpus == "request_routing":
        return {item.rule_id for item in findings if item.control_family == "request-routing"}
    allowed = _FAMILY_RULES[corpus]
    return {item.rule_id for item in findings if item.rule_id in allowed}


@pytest.mark.parametrize(
    ("corpus", "case"),
    _cases(),
    ids=[f"{name}:{case['file']}" for name, case in _cases()],
)
def test_phase1_corpus_case(tmp_path, corpus, case):
    relative = case.get("path") or case["file"]
    source = (_FIXTURES / corpus / case["file"]).read_text(encoding="utf-8")
    target = tmp_path / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding="utf-8")
    language = _language_for(relative)
    scope = ScopeResult(
        files=[ScopedFile(path=relative.replace("\\", "/"), size=target.stat().st_size, language=language)]
    )
    findings, _dropped = detect(tmp_path, scope)
    assert _found_rules(corpus, findings) == set(case["rules"]), case.get("note", f"{corpus}/{case['file']}")


@pytest.mark.parametrize("corpus", _CORPORA)
def test_phase1_corpus_lists_every_specimen(corpus):
    root = _FIXTURES / corpus
    listed = {item["file"] for item in json.loads((root / "expectations.json").read_text(encoding="utf-8"))}
    on_disk = {
        path.name
        for path in root.iterdir()
        if path.is_file() and path.name != "expectations.json"
    }
    assert listed == on_disk
