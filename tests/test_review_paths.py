"""Assess review list includes selected infra/config paths."""

from __future__ import annotations

from silentblue.models import ScopedFile, ScopeConfig, ScopeResult
from silentblue.reviewlist import build_review_list
from silentblue.scope import collect_scope, is_review_path, is_source_path


def test_is_review_path_covers_infra():
    assert is_source_path("app.py")
    assert is_review_path("app.py")
    assert is_review_path("Dockerfile")
    assert is_review_path(".github/workflows/ci.yml")
    assert is_review_path("infra/main.tf")
    assert is_review_path("application.yml")
    assert not is_source_path("Dockerfile")
    assert not is_review_path("README.md")


def test_build_review_list_includes_dockerfile(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM alpine\nUSER root\n", encoding="utf-8")
    scope = collect_scope(tmp_path, ScopeConfig())
    paths, note = build_review_list(tmp_path, scope, tmp_path / "state")
    assert "app.py" in paths
    assert "Dockerfile" in paths
    assert "Docker" in note or "docker" in note.lower() or "config" in note.lower()
