"""Initialized git submodules stay in scope; missing checkouts are reported."""

from __future__ import annotations

from silentblue.models import ScopeConfig
from silentblue.reviewlist import build_review_list
from silentblue.scope import collect_scope
from silentblue.submodules import classify_submodules, expand_changed_paths, submodule_paths


def test_gitmodules_paths_are_classified(tmp_path):
    (tmp_path / ".gitmodules").write_text(
        "\n".join(
            [
                '[submodule "libs/core"]',
                "\tpath = libs/core",
                "\turl = https://example.invalid/core.git",
                '[submodule "missing"]',
                "\tpath = vendor/missing",
                "\turl = https://example.invalid/missing.git",
                "",
            ]
        ),
        encoding="utf-8",
    )
    core = tmp_path / "libs" / "core"
    core.mkdir(parents=True)
    (core / "mod.py").write_text("x = 1\n", encoding="utf-8")
    paths = submodule_paths(tmp_path)
    assert paths == ["libs/core", "vendor/missing"]
    ready, gaps = classify_submodules(tmp_path, paths)
    assert ready == ["libs/core"]
    assert gaps == [("vendor/missing", "submodule_uninitialized")]


def test_collect_scope_includes_submodule_source_and_gaps(tmp_path):
    (tmp_path / ".gitmodules").write_text(
        '[submodule "libs/core"]\n\tpath = libs/core\n\turl = https://example.invalid/core.git\n',
        encoding="utf-8",
    )
    core = tmp_path / "libs" / "core"
    core.mkdir(parents=True)
    (core / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("y = 2\n", encoding="utf-8")
    (tmp_path / ".gitmodules").write_text(
        "\n".join(
            [
                '[submodule "libs/core"]',
                "\tpath = libs/core",
                "\turl = https://example.invalid/core.git",
                '[submodule "vendor/missing"]',
                "\tpath = vendor/missing",
                "\turl = https://example.invalid/missing.git",
                "",
            ]
        ),
        encoding="utf-8",
    )
    scope = collect_scope(tmp_path, ScopeConfig())
    assert {item.path for item in scope.files} >= {"app.py", "libs/core/mod.py"}
    assert scope.submodules == ["libs/core"]
    assert [(item.path, item.reason) for item in scope.submodule_gaps] == [
        ("vendor/missing", "submodule_uninitialized")
    ]


def test_changed_submodule_gitlink_expands_review_paths(tmp_path):
    (tmp_path / ".gitmodules").write_text(
        '[submodule "libs/core"]\n\tpath = libs/core\n\turl = https://example.invalid/core.git\n',
        encoding="utf-8",
    )
    core = tmp_path / "libs" / "core"
    core.mkdir(parents=True)
    (core / "a.py").write_text("a = 1\n", encoding="utf-8")
    (core / "b.py").write_text("b = 1\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    allowed = {"app.py", "libs/core/a.py", "libs/core/b.py"}
    expanded = expand_changed_paths(tmp_path, ["libs/core"], allowed)
    assert expanded == ["libs/core/a.py", "libs/core/b.py"]


def test_review_list_includes_submodule_source_without_threat_model(tmp_path):
    (tmp_path / ".gitmodules").write_text(
        '[submodule "libs/core"]\n\tpath = libs/core\n\turl = https://example.invalid/core.git\n',
        encoding="utf-8",
    )
    core = tmp_path / "libs" / "core"
    core.mkdir(parents=True)
    (core / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("y = 2\n", encoding="utf-8")
    scope = collect_scope(tmp_path, ScopeConfig())
    paths, note = build_review_list(tmp_path, scope, tmp_path / "state")
    assert "app.py" in paths
    assert "libs/core/mod.py" in paths
    assert "submodule" in note.lower()
