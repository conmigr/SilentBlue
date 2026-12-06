"""External per-repository output workspace.

Scanned repositories stay untouched during scan, session, threat-model, deploy,
ingest, remediate (report-only), and validate runs. Generated artifacts live
outside the scanned repository under `<output_root>/<repo_name>/`:

- `<repo_name>/security-scan/` (`findings.json`, `latest.*`, `*_report.*`, `history/`, `threat-model.*`)
- `<repo_name>/security-remediation/` (`sb1_<case_id>.json`)
- `<repo_name>/run_manifest_*.json` (unless `--manifest-dir` overrides it)
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from silentblue.errors import UsageError
from silentblue.paths import is_reparse_point, is_within

REPORT_SUBDIR = "security-scan"
REMEDIATION_SUBDIR = "security-remediation"
_MARKER = ".silentblue_repo"
_SAFE_CHARS = re.compile(r"[^A-Za-z0-9._-]+")


def resolve_output_root(
    repo: Path,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> Path:
    """Resolve the base directory that holds per-repository output workspaces."""

    root = repo.expanduser().resolve()
    if output_dir is not None:
        return _validated_root(root, output_dir)
    env_raw = os.environ.get("SILENTBLUE_OUTPUT_DIR", "").strip()
    if env_raw:
        return _validated_root(root, Path(env_raw))

    active_cwd = (cwd or Path.cwd()).expanduser().resolve()
    cwd_scans = active_cwd / "scans"
    if not is_within(root, cwd_scans) and not is_reparse_point(cwd_scans):
        return cwd_scans

    harness_root = Path(__file__).resolve().parents[2]
    if (harness_root / "pyproject.toml").is_file():
        harness_scans = harness_root / "scans"
        if not is_within(root, harness_scans) and not is_reparse_point(harness_scans):
            return harness_scans

    home_scans = (Path.home() / ".silentblue" / "scans").expanduser()
    return _validated_root(root, home_scans)


def repo_workspace(
    repo: Path,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> Path:
    """Return `<output_root>/<repo_name>` (or `<repo_name>-<hash>` on name collision)."""

    root = repo.expanduser().resolve()
    scans_root = resolve_output_root(root, output_dir=output_dir, cwd=cwd)
    slot_name = _safe_slot_name(root.name)
    primary = scans_root / slot_name
    if is_reparse_point(primary):
        raise UsageError("output directory must be a real directory")
    if primary.exists() and not primary.is_dir():
        raise UsageError("output directory must be a real directory")
    marker = primary / _MARKER
    norm_root = _norm_path(root)
    if marker.is_file() and not is_reparse_point(marker):
        try:
            recorded = marker.read_text(encoding="utf-8").strip()
        except OSError:
            recorded = ""
        if recorded and _norm_path(Path(recorded)) != norm_root:
            digest = hashlib.sha256(norm_root.encode("utf-8")).hexdigest()[:8]
            alt = scans_root / f"{slot_name}-{digest}"
            if is_reparse_point(alt) or (alt.exists() and not alt.is_dir()):
                raise UsageError("output directory must be a real directory")
            return alt
    return primary


def ensure_repo_workspace(
    repo: Path,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> Path:
    """Create and validate the external workspace directory for `repo`."""

    root = repo.expanduser().resolve()
    ws = repo_workspace(root, output_dir=output_dir, cwd=cwd)
    if is_reparse_point(ws) or (ws.exists() and not ws.is_dir()):
        raise UsageError("output directory must be a real directory")
    ws.mkdir(parents=True, exist_ok=True)
    if is_reparse_point(ws) or is_within(root, ws):
        raise UsageError("output directory must be outside the repository")
    marker = ws / _MARKER
    if not marker.exists():
        try:
            marker.write_text(str(root) + "\n", encoding="utf-8", newline="\n")
        except OSError:
            pass
    return ws


def report_dir_for(
    repo: Path,
    dirname: str = REPORT_SUBDIR,
    *,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> Path:
    """Return `<repo_workspace>/<dirname>` without creating directories."""

    ws = repo_workspace(repo, output_dir=output_dir, cwd=cwd)
    return assert_workspace_subdir(repo, ws, dirname, label="output directory")


def remediation_dir_for(
    repo: Path,
    *,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> Path:
    """Return `<repo_workspace>/security-remediation` without creating directories."""

    ws = repo_workspace(repo, output_dir=output_dir, cwd=cwd)
    return assert_workspace_subdir(repo, ws, REMEDIATION_SUBDIR, label="remediation directory")


def manifest_dir_for(
    repo: Path,
    explicit: Path | None = None,
    *,
    output_dir: Path | None = None,
    cwd: Path | None = None,
) -> Path:
    """Return `explicit` manifest directory or the external `<repo_workspace>`."""

    root = repo.expanduser().resolve()
    if explicit is not None:
        raw = explicit.expanduser()
        if is_reparse_point(raw):
            raise UsageError("manifest directory must be a real directory")
        resolved = raw.resolve()
        if is_within(root, resolved):
            raise UsageError("manifest directory must be outside the repository")
        return resolved
    return ensure_repo_workspace(root, output_dir=output_dir, cwd=cwd)


def assert_workspace_subdir(
    repo: Path,
    ws: Path,
    subdir: str,
    *,
    label: str = "output directory",
) -> Path:
    """Validate that `ws / subdir` is a real directory path outside `repo`."""

    cleaned = subdir.strip()
    if not cleaned or cleaned in {".", ".."} or "/" in cleaned or "\\" in cleaned:
        raise UsageError(f"invalid {label}")
    root = repo.expanduser().resolve()
    if is_reparse_point(ws) or (ws.exists() and not ws.is_dir()):
        raise UsageError(f"{label} must be a real directory")
    target = ws / cleaned
    if is_reparse_point(target) or (target.exists() and not target.is_dir()):
        raise UsageError(f"{label} must be a real directory")
    probe = target.resolve() if target.exists() else ws.resolve()
    if is_within(root, probe):
        raise UsageError(f"{label} must be outside the repository")
    return target


def _validated_root(repo_root: Path, candidate: Path) -> Path:
    raw = candidate.expanduser()
    if is_reparse_point(raw) or (raw.exists() and not raw.is_dir()):
        raise UsageError("output directory must be a real directory")
    resolved = raw.resolve()
    if is_within(repo_root, resolved):
        raise UsageError("output directory must be outside the repository")
    return resolved


def _safe_slot_name(name: str) -> str:
    cleaned = _SAFE_CHARS.sub("_", name.strip()).strip("._")
    return cleaned or "repository"


def _norm_path(path: Path) -> str:
    try:
        resolved = str(path.expanduser().resolve())
    except OSError:
        resolved = str(path)
    return os.path.normcase(os.path.normpath(resolved))
