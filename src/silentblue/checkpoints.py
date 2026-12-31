"""Checkpoint store. Invalid files are discarded."""

from __future__ import annotations

import json
import logging
import os
import shutil
import time
from pathlib import Path

from pydantic import ValidationError

from silentblue.models import CheckpointEnvelope, RunState, StageName

logger = logging.getLogger(__name__)


def _replace(path: Path, text: str) -> None:
    """Write beside the file and swap it in, so an interruption keeps the last good copy."""

    scratch = path.with_suffix(".tmp")
    scratch.write_text(text, encoding="utf-8")
    for attempt in range(5):
        try:
            os.replace(scratch, path)
            return
        except PermissionError:  # Windows: another reader briefly holds the file
            if attempt == 4:
                path.write_text(text, encoding="utf-8")
                scratch.unlink(missing_ok=True)
                return
            time.sleep(0.05)


class CheckpointStore:
    """JSON checkpoints for one run, kept outside the target repository."""

    def __init__(self, run_dir: Path) -> None:
        self.run_dir = run_dir
        self.checkpoint_dir = run_dir / "checkpoints"

    def reset(self) -> None:
        if self.run_dir.exists():
            shutil.rmtree(self.run_dir)
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)

    def save(self, stage: StageName, state: RunState, complete: bool = True) -> None:
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)
        envelope = CheckpointEnvelope(stage=stage, state=state, complete=complete)
        _replace(self.checkpoint_dir / f"{stage}.json", json.dumps(envelope.model_dump(mode="json"), indent=2) + "\n")

    def save_verified(self, state: RunState) -> None:
        """Keep verification progress, which runs after the last stage checkpoint."""

        self.run_dir.mkdir(parents=True, exist_ok=True)
        _replace(self.run_dir / "verified.json", state.model_dump_json())

    def load_verified(self) -> RunState | None:
        try:
            return RunState.model_validate_json((self.run_dir / "verified.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def saved_version(self) -> str:
        """Version that wrote these checkpoints, even when they can no longer be used."""

        for path in sorted(self.checkpoint_dir.glob("d*.json")):
            try:
                return str(json.loads(path.read_text(encoding="utf-8"))["state"]["tool_version"])
            except (OSError, ValueError, KeyError, TypeError):
                continue
        return ""

    def load(
        self,
        stage: StageName,
        *,
        repo: str,
        tool_version: str,
        ruleset_digest: str = "",
    ) -> RunState | None:
        envelope = self._read(
            stage,
            repo=repo,
            tool_version=tool_version,
            ruleset_digest=ruleset_digest,
        )
        if envelope is None or not envelope.complete:
            return None
        return envelope.state

    def load_partial(
        self,
        stage: StageName,
        *,
        repo: str,
        tool_version: str,
        ruleset_digest: str = "",
    ) -> RunState | None:
        """Return an in-progress checkpoint. A finished stage is not partial."""

        envelope = self._read(
            stage,
            repo=repo,
            tool_version=tool_version,
            ruleset_digest=ruleset_digest,
        )
        if envelope is None or envelope.complete:
            return None
        return envelope.state

    def _read(
        self,
        stage: StageName,
        *,
        repo: str,
        tool_version: str,
        ruleset_digest: str = "",
    ) -> CheckpointEnvelope | None:
        path = self.checkpoint_dir / f"{stage}.json"
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            envelope = CheckpointEnvelope.model_validate(data)
        except (OSError, json.JSONDecodeError, ValidationError):
            logger.warning("discarding checkpoint %s", stage)
            return None
        state = envelope.state
        if envelope.stage != stage or state.repo != repo or state.tool_version != tool_version:
            logger.warning("discarding checkpoint %s", stage)
            return None
        if ruleset_digest and state.ruleset_digest and state.ruleset_digest != ruleset_digest:
            logger.warning("discarding stale ruleset checkpoint %s", stage)
            return None
        return envelope


def prune_repo_runs(state_dir: Path, repo: Path) -> int:
    """Remove cached run directories belonging to a specific repository."""

    runs_root = state_dir / "runs"
    if not runs_root.is_dir():
        return 0
    target = str(repo.expanduser().resolve())
    removed = 0
    for run_dir in list(runs_root.iterdir()):
        if not run_dir.is_dir():
            continue
        matched = False
        checkpoints = run_dir / "checkpoints"
        if checkpoints.is_dir():
            for cp in checkpoints.glob("*.json"):
                try:
                    data = json.loads(cp.read_text(encoding="utf-8"))
                    saved_repo = str((data.get("state") or {}).get("repo") or "")
                except (OSError, json.JSONDecodeError, AttributeError):
                    continue
                if saved_repo == target:
                    matched = True
                    break
        if matched:
            shutil.rmtree(run_dir, ignore_errors=True)
            removed += 1
    return removed


def prune_runs(
    state_dir: Path,
    *,
    keep_runs: int,
    max_age_days: float,
    dry_run: bool,
) -> list[Path]:
    """Remove run directories that are too old or beyond the keep window."""

    runs_root = state_dir / "runs"
    if not runs_root.is_dir():
        return []
    runs = [path for path in runs_root.iterdir() if path.is_dir()]
    runs.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    now = time.time()
    max_age = max_age_days * 86400
    removed: list[Path] = []
    for index, path in enumerate(runs):
        age = now - path.stat().st_mtime
        if index >= keep_runs or age > max_age:
            removed.append(path)
            if not dry_run:
                shutil.rmtree(path)
    return removed
