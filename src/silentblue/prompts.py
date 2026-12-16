"""Load, validate, and render versioned prompt templates from ``prompts/*.md``.

Prompts live in Markdown files with YAML frontmatter and ``## System`` /
``## User`` sections so operators can inspect, evaluate, and update them
without editing Python source. Double-brace ``{{name}}`` placeholders avoid
colliding with JSON examples in prompt text.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from silentblue.errors import UsageError
from silentblue.paths import is_reparse_point, is_within

_ROOT = Path(__file__).resolve().parent / "prompts"
_ID = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_PLACEHOLDER = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}")
_SECTION = re.compile(r"(?m)^##\s+(System|User)\s*$")


@dataclass(frozen=True)
class PromptTemplate:
    """One parsed prompt template."""

    prompt_id: str
    version: str
    stage: str
    schema: str
    description: str
    system: str
    user: str
    source: Path

    @property
    def placeholders(self) -> frozenset[str]:
        return frozenset(_PLACEHOLDER.findall(self.system) + _PLACEHOLDER.findall(self.user))

    def render(self, **values: object) -> tuple[str, str]:
        return self.render_system(**values), self.render_user(**values)

    def render_system(self, **values: object) -> str:
        return _substitute(self.system, values, self.prompt_id)

    def render_user(self, **values: object) -> str:
        return _substitute(self.user, values, self.prompt_id)


def _override_dir(repo: Path | None = None) -> Path | None:
    raw = os.environ.get("SILENTBLUE_PROMPTS_DIR", "").strip()
    if not raw:
        return None
    candidate = Path(raw).expanduser()
    if is_reparse_point(candidate):
        raise UsageError("SILENTBLUE_PROMPTS_DIR must not be a symlink or junction")
    resolved = candidate.resolve()
    if not resolved.is_dir():
        raise UsageError(f"SILENTBLUE_PROMPTS_DIR is not a directory: {raw}")
    if repo is not None and is_within(repo.expanduser().resolve(), resolved):
        raise UsageError("SILENTBLUE_PROMPTS_DIR must be outside the repository")
    return resolved


def list_prompts(*, repo: Path | None = None) -> list[PromptTemplate]:
    """Return every available prompt, applying valid ``SILENTBLUE_PROMPTS_DIR`` overrides."""

    by_id: dict[str, PromptTemplate] = {}
    for path in sorted(_ROOT.glob("*.md")):
        tpl = _load_file(path)
        by_id[tpl.prompt_id] = tpl
    override = _override_dir(repo)
    if override is not None:
        for path in sorted(override.glob("*.md")):
            if is_reparse_point(path) or not is_within(override, path):
                continue
            tpl = _load_file(path)
            by_id[tpl.prompt_id] = tpl
    return [by_id[key] for key in sorted(by_id)]


def get_prompt(name: str, *, repo: Path | None = None) -> PromptTemplate | None:
    """Return one prompt by id or filename stem (underscores normalized to hyphens)."""

    wanted = name.strip().lower().replace("_", "-")
    if not wanted:
        return None
    override = _override_dir(repo)
    if override is not None:
        for candidate_name in (f"{name}.md", f"{wanted}.md", f"{wanted.replace('-', '_')}.md"):
            candidate = override / candidate_name
            if candidate.is_file() and not is_reparse_point(candidate) and is_within(override, candidate):
                return _load_file(candidate)
    return _bundled_map().get(wanted)


def load_prompt(name: str, *, repo: Path | None = None) -> PromptTemplate:
    """Return a prompt or raise ``KeyError`` when missing."""

    tpl = get_prompt(name, repo=repo)
    if tpl is None:
        raise KeyError(f"unknown prompt: {name}")
    return tpl


def render_prompt(name: str, *, repo: Path | None = None, **values: object) -> tuple[str, str]:
    """Load ``name`` and substitute ``{{placeholders}}`` in both System and User sections."""

    return load_prompt(name, repo=repo).render(**values)


def prompts_digest(*, repo: Path | None = None) -> str:
    """Return a deterministic digest covering bundled (and active override) prompt bytes."""

    hasher = hashlib.sha256()
    for tpl in list_prompts(repo=repo):
        hasher.update(tpl.prompt_id.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(tpl.source.read_bytes())
        hasher.update(b"\0")
    return hasher.hexdigest()[:12]


@lru_cache(maxsize=1)
def _bundled_map() -> dict[str, PromptTemplate]:
    found: dict[str, PromptTemplate] = {}
    for path in sorted(_ROOT.glob("*.md")):
        tpl = _load_file(path)
        if tpl.prompt_id in found:
            raise ValueError(f"duplicate prompt id: {tpl.prompt_id}")
        found[tpl.prompt_id] = tpl
    return found


def _load_file(path: Path) -> PromptTemplate:
    text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    if not text.startswith("---\n"):
        raise ValueError(f"{path.name} is missing frontmatter")
    end = text.find("\n---\n", 4)
    if end < 0:
        raise ValueError(f"{path.name} frontmatter does not close")
    raw = yaml.safe_load(text[4:end])
    if not isinstance(raw, dict):
        raise ValueError(f"{path.name} frontmatter is not a map")
    prompt_id = str(raw.get("id") or "").strip()
    version = str(raw.get("version") or "1.0").strip()
    stage = str(raw.get("stage") or "").strip()
    schema = str(raw.get("schema") or "").strip()
    description = str(raw.get("description") or "").strip()
    if not prompt_id or _ID.fullmatch(prompt_id) is None:
        raise ValueError(f"{path.name} has invalid prompt id")
    if not stage or not description:
        raise ValueError(f"{path.name} is missing stage or description")
    body = text[end + 5 :].strip()
    system, user = _split_sections(body, path.name)
    if not system and not user:
        raise ValueError(f"{path.name} has empty System and User sections")
    return PromptTemplate(
        prompt_id=prompt_id,
        version=version,
        stage=stage,
        schema=schema,
        description=description,
        system=system,
        user=user,
        source=path,
    )


def _split_sections(body: str, filename: str) -> tuple[str, str]:
    matches = list(_SECTION.finditer(body))
    if not matches:
        return "", body
    sections: dict[str, str] = {}
    for index, match in enumerate(matches):
        name = match.group(1).lower()
        start = match.end()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(body)
        if name in sections:
            raise ValueError(f"{filename} repeats ## {match.group(1)}")
        sections[name] = body[start:end].strip()
    return sections.get("system", ""), sections.get("user", "")


def _substitute(template: str, values: dict[str, object], prompt_id: str) -> str:
    if not template:
        return ""
    needed = set(_PLACEHOLDER.findall(template))
    missing = sorted(key for key in needed if key not in values)
    if missing:
        raise ValueError(f"prompt {prompt_id} missing placeholder(s): {', '.join(missing)}")

    def replace(match: re.Match[str]) -> str:
        return str(values[match.group(1)])

    return _PLACEHOLDER.sub(replace, template)
