"""Case files under security-remediation in the external output workspace."""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import ValidationError

from silentblue.errors import UsageError
from silentblue.models import CASE_ID, FinalReport, RemediationCase
from silentblue.paths import is_reparse_point, is_within
from silentblue.workspace import (
    REMEDIATION_SUBDIR,
    REPORT_SUBDIR,
    assert_workspace_subdir,
    ensure_repo_workspace,
    remediation_dir_for,
    report_dir_for,
)

DIRNAME = REMEDIATION_SUBDIR
_MAX_BYTES = 512 * 1024


def assert_real_dir(
    repo: Path,
    dirname: str = DIRNAME,
    *,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> Path:
    """Validate the external remediation directory outside the repository."""

    ws = ensure_repo_workspace(repo, output_dir=output_dir, cwd=cwd)
    return assert_workspace_subdir(repo, ws, dirname, label="remediation directory")


def findings_file(
    repo: Path,
    explicit: Path | None,
    *,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> Path:
    """Locate findings.json in the external workspace (or at an explicit path outside `repo`)."""

    root = repo.expanduser().resolve()
    if explicit is not None:
        raw = explicit.expanduser()
        if is_reparse_point(raw) or not raw.is_file():
            raise UsageError("findings file must be a real file outside the repository")
        resolved = raw.resolve()
        if is_within(root, resolved):
            raise UsageError("findings file must live outside the repository")
        return resolved
    path = report_dir_for(root, REPORT_SUBDIR, output_dir=output_dir, cwd=cwd) / "findings.json"
    if is_reparse_point(path) or not path.is_file():
        if not path.exists():
            raise UsageError("findings.json is missing; run a scan first")
        raise UsageError("findings file must be a real file outside the repository")
    return path


def load_report(path: Path) -> FinalReport:
    try:
        return FinalReport.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValidationError, ValueError) as exc:
        raise UsageError("findings.json is not a Silent Blue report") from exc


def read_source(repo: Path, relative: str) -> str | None:
    """Read one in-scope text file. Links that leave the repository are refused."""

    path = repo / relative
    if not is_within(repo, path) or is_reparse_point(path) or not path.is_file():
        return None
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\0" in raw[:8192] or len(raw) > _MAX_BYTES:
        return None
    return raw.decode("utf-8", errors="replace")


def case_path(
    repo: Path,
    case_id: str,
    *,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> Path:
    if CASE_ID.fullmatch(case_id) is None:
        raise UsageError("case id is not a Silent Blue case")
    directory = remediation_dir_for(repo, output_dir=output_dir, cwd=cwd)
    return directory / f"{case_id}.json"


def save_case(
    repo: Path,
    case: RemediationCase,
    *,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> Path:
    directory = assert_real_dir(repo, DIRNAME, output_dir=output_dir, cwd=cwd)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{case.case_id}.json"
    if CASE_ID.fullmatch(case.case_id) is None:
        raise UsageError("case id is not a Silent Blue case")
    if is_within(repo.expanduser().resolve(), path.resolve()):
        raise UsageError("case path must stay outside the repository")
    _atomic_write(path, case.model_dump_json(indent=2, exclude_none=True) + "\n")
    return path


def load_case(path: Path) -> RemediationCase:
    return RemediationCase.model_validate_json(path.read_text(encoding="utf-8"))


def list_cases(
    repo: Path,
    *,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> list[Path]:
    directory = remediation_dir_for(repo, output_dir=output_dir, cwd=cwd)
    if is_reparse_point(directory) or not directory.is_dir():
        return []
    root = repo.expanduser().resolve()
    found: list[Path] = []
    for path in sorted(directory.glob("sb1_*.json")):
        if path.is_file() and not is_reparse_point(path) and not is_within(root, path.resolve()):
            found.append(path)
    return found


def split_lines(text: str) -> tuple[list[str], bool]:
    return text.splitlines(), text.endswith("\n")


def join_lines(lines: list[str], trailing: bool) -> str:
    body = "\n".join(lines)
    if trailing:
        return body + "\n"
    return body


def span(lines: list[str], start: int, end: int) -> str:
    if start < 1 or end < start or end > len(lines):
        return ""
    return "\n".join(lines[start - 1 : end])


def _atomic_write(path: Path, text: str) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(text, encoding="utf-8", newline="\n")
    temporary.replace(path)
