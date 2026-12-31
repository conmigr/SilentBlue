"""Active manifest classification, ruleset digest, and package import aliases.

Backup, snapshot, and unreferenced custom requirement files are inactive
artifacts. They do not trigger dependency advisories or unpinned-manifest gaps.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from silentblue.models import ScopeResult
from silentblue.paths import is_reparse_point, is_within

_BACKUP_STEM = re.compile(
    r"(?i)(?:^|[-_.])(?:backup|backups|bak|old|orig|copy|copied|archive|archived|"
    r"deprecated|obsolete|unused|stale|tmp|temp|save|saved|\d{4}[-_]?\d{2}(?:[-_]?\d{2})?|\d{4})(?:$|[-_.])"
)
_BACKUP_EXT = frozenset({".bak", ".old", ".orig", ".save", ".tmp", ".swp"})
_CANONICAL_REQ = frozenset(
    {
        "requirements.txt",
        "requirements.in",
        "requirements-dev.txt",
        "requirements_dev.txt",
        "requirements-prod.txt",
        "requirements_prod.txt",
        "requirements-production.txt",
        "requirements_production.txt",
        "requirements-test.txt",
        "requirements_test.txt",
        "requirements-testing.txt",
        "requirements_testing.txt",
        "requirements-ci.txt",
        "requirements_ci.txt",
        "requirements-base.txt",
        "requirements_base.txt",
        "constraints.txt",
    }
)
_CANONICAL_DIR_PARTS = frozenset({"base", "common", "prod", "production", "dev", "development", "test", "testing", "ci", "local"})
_REQ_INCLUDE = re.compile(r"^\s*-(?:r|-requirement|c|-constraint)\s+([^\s#]+)")
_REF_FILES = frozenset(
    {
        "dockerfile",
        "containerfile",
        "makefile",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "tox.ini",
        "noxfile.py",
        "justfile",
        "procfile",
    }
)

PACKAGE_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "attrs": ("attr", "attrs"),
    "beautifulsoup4": ("bs4",),
    "bs4": ("bs4",),
    "dnspython": ("dns",),
    "faiss-cpu": ("faiss",),
    "faiss-gpu": ("faiss",),
    "gitpython": ("git",),
    "graphql-core": ("graphql",),
    "grpcio": ("grpc",),
    "importlib-metadata": ("importlib_metadata",),
    "jinja2": ("jinja2",),
    "markdown-it-py": ("markdown_it",),
    "msgpack-python": ("msgpack",),
    "mysqlclient": ("MySQLdb",),
    "opencv-contrib-python": ("cv2",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "pillow": ("PIL",),
    "protobuf": ("google.protobuf", "google"),
    "psycopg-binary": ("psycopg",),
    "psycopg2-binary": ("psycopg2",),
    "pycryptodome": ("Crypto",),
    "pycryptodomex": ("Cryptodome",),
    "pygithub": ("github",),
    "pyjwt": ("jwt",),
    "pymongo": ("pymongo", "bson"),
    "pymysql": ("pymysql",),
    "pynacl": ("nacl",),
    "pyopenssl": ("OpenSSL",),
    "pypdf2": ("PyPDF2",),
    "pyserial": ("serial",),
    "python-dateutil": ("dateutil",),
    "python-dotenv": ("dotenv",),
    "python-jose": ("jose",),
    "python-ldap": ("ldap",),
    "python-magic": ("magic",),
    "python-multipart": ("multipart", "python_multipart"),
    "pyyaml": ("yaml",),
    "scikit-image": ("skimage",),
    "scikit-learn": ("sklearn",),
    "typing-extensions": ("typing_extensions",),
    "umap-learn": ("umap",),
    "websocket-client": ("websocket",),
}

RUNTIME_RUNNERS: frozenset[str] = frozenset(
    {"gunicorn", "uvicorn", "hypercorn", "daphne", "waitress", "celery", "alembic"}
)

_digest_cache: dict[str, str] = {}


def ruleset_digest() -> str:
    """Short hash of the core analysis modules and prompt templates."""

    override = os.environ.get("SILENTBLUE_PROMPTS_DIR", "").strip()
    if not override and "" in _digest_cache:
        return _digest_cache[""]
    base = Path(__file__).resolve().parent
    names = (
        "assess.py",
        "c_memory.py",
        "catalog.py",
        "cluster.py",
        "coverage.py",
        "access.py",
        "access_review.py",
        "deploy.py",
        "detectors.py",
        "entrypoints.py",
        "evidence.py",
        "execution.py",
        "frameworks.py",
        "hardening.py",
        "languages.py",
        "manifests.py",
        "playbooks.py",
        "prompts.py",
        "reach.py",
        "reading.py",
        "repair.py",
        "report.py",
        "request_routing.py",
        "reviewlist.py",
        "roles.py",
        "scope.py",
        "supply.py",
        "titles.py",
        "verify.py",
    )
    hasher = hashlib.sha256()
    for name in names:
        target = base / name
        try:
            hasher.update(name.encode("utf-8"))
            hasher.update(target.read_bytes())
        except OSError:
            continue
    prompts_dir = base / "prompts"
    if prompts_dir.is_dir():
        for target in sorted(prompts_dir.glob("*.md")):
            try:
                hasher.update(f"prompts/{target.name}".encode("utf-8"))
                hasher.update(target.read_bytes())
            except OSError:
                continue
    if override:
        override_path = Path(override).expanduser()
        if override_path.is_dir() and not is_reparse_point(override_path):
            for target in sorted(override_path.glob("*.md")):
                if is_reparse_point(target) or not is_within(override_path.resolve(), target):
                    continue
                try:
                    hasher.update(f"override/{target.name}".encode("utf-8"))
                    hasher.update(target.read_bytes())
                except OSError:
                    continue
    digest = hasher.hexdigest()[:12]
    if not override:
        _digest_cache[""] = digest
    return digest


def is_requirement_candidate(relative: str) -> bool:
    """True when a filename looks like a pip requirements or constraints file."""

    name = _basename(relative)
    if name.endswith("~"):
        return False
    ext = Path(name).suffix.lower()
    if ext in _BACKUP_EXT:
        return False
    if name == "constraints.txt":
        return True
    if name.startswith("requirements") and ext in {".txt", ".in", ".pip"}:
        return True
    parts = [part.lower() for part in relative.replace("\\", "/").split("/") if part]
    return len(parts) >= 2 and parts[-2] == "requirements" and ext in {".txt", ".in"}


def is_inactive_manifest(relative: str, active: set[str] | None = None) -> bool:
    """True when a requirement or manifest path is a backup, archive, or unreferenced snapshot."""

    portable = relative.replace("\\", "/")
    name = _basename(portable)
    if name.endswith("~") or Path(name).suffix.lower() in _BACKUP_EXT:
        return True
    stem = Path(name).stem.lower()
    if _BACKUP_STEM.search(stem):
        return True
    parts = [part.lower() for part in portable.split("/") if part]
    if any(_BACKUP_STEM.search(part) for part in parts[:-1]):
        return True
    if is_requirement_candidate(portable):
        if active is not None:
            return portable not in active
        return not _is_canonical_requirement(portable)
    return False


def active_requirement_files(repo: Path, scope: ScopeResult) -> set[str]:
    """Return in-scope requirement/constraint files that are canonical or referenced."""

    root = repo.resolve()
    candidates = [
        item.path.replace("\\", "/")
        for item in scope.files
        if is_requirement_candidate(item.path) and not _has_backup_marker(item.path)
    ]
    if not candidates:
        return set()
    candidate_set = set(candidates)
    by_name: dict[str, list[str]] = {}
    for rel in candidates:
        by_name.setdefault(_basename(rel), []).append(rel)

    active: set[str] = {rel for rel in candidates if _is_canonical_requirement(rel)}
    for item in scope.files:
        portable = item.path.replace("\\", "/")
        if not _can_reference_requirements(portable):
            continue
        text = _safe_read(root, portable)
        if not text:
            continue
        for rel in candidates:
            if rel in active:
                continue
            base = _basename(rel)
            if rel in text or base in text:
                active.add(rel)

    queue = list(active)
    while queue:
        current = queue.pop()
        text = _safe_read(root, current)
        if not text:
            continue
        parent = current.rsplit("/", 1)[0] if "/" in current else ""
        for line in text.splitlines():
            match = _REQ_INCLUDE.match(line)
            if not match:
                continue
            target = match.group(1).strip().strip("'\"")
            joined = f"{parent}/{target}".lstrip("/") if parent else target
            normalized = Path(joined).as_posix()
            for candidate in (normalized, *by_name.get(_basename(normalized), ())):
                if candidate in candidate_set and not _has_backup_marker(candidate) and candidate not in active:
                    active.add(candidate)
                    queue.append(candidate)

    if not active and len(candidates) == 1:
        only = candidates[0]
        if not _has_sibling_canonical_manifest(scope):
            active.add(only)
    return active


def import_roots_for(package_name: str) -> tuple[str, ...]:
    """Module roots that count as importing a PyPI or npm package."""

    lowered = package_name.strip().lower()
    if not lowered:
        return ()
    normalized = lowered.replace("_", "-")
    aliases = PACKAGE_IMPORT_ALIASES.get(normalized) or PACKAGE_IMPORT_ALIASES.get(lowered)
    default = lowered.split(".")[0].replace("-", "_")
    if aliases:
        roots = [item.split(".")[0] for item in aliases]
        if default not in {item.lower() for item in roots}:
            roots.append(default)
        return tuple(roots)
    return (default,)


def _is_canonical_requirement(portable: str) -> bool:
    if _has_backup_marker(portable):
        return False
    name = _basename(portable)
    if name in _CANONICAL_REQ:
        return True
    parts = [part.lower() for part in portable.split("/") if part]
    if len(parts) >= 2 and parts[-2] == "requirements":
        stem = Path(name).stem.lower()
        return stem in _CANONICAL_DIR_PARTS
    return False


def _has_backup_marker(portable: str) -> bool:
    name = _basename(portable)
    if name.endswith("~") or Path(name).suffix.lower() in _BACKUP_EXT:
        return True
    stem = Path(name).stem.lower()
    if _BACKUP_STEM.search(stem):
        return True
    parts = [part.lower() for part in portable.replace("\\", "/").split("/") if part]
    return any(_BACKUP_STEM.search(part) for part in parts[:-1])


def _can_reference_requirements(portable: str) -> bool:
    name = _basename(portable)
    if name in _REF_FILES or name.endswith((".dockerfile", ".sh", ".ps1", ".bat", ".cmd")):
        return True
    return "/.github/workflows/" in f"/{portable}" or name in {".gitlab-ci.yml", "azure-pipelines.yml"}


def _has_sibling_canonical_manifest(scope: ScopeResult) -> bool:
    canonical = {"pyproject.toml", "pipfile", "poetry.lock", "uv.lock", "pipfile.lock", "pdm.lock"}
    return any(_basename(item.path) in canonical for item in scope.files)


def _safe_read(root: Path, relative: str) -> str:
    path = root / relative
    if not is_within(root, path) or is_reparse_point(path) or not path.is_file():
        return ""
    try:
        raw = path.read_bytes()[:200_000]
    except OSError:
        return ""
    if b"\0" in raw[:4096]:
        return ""
    return raw.decode("utf-8", errors="replace")


def _basename(relative: str) -> str:
    return relative.replace("\\", "/").rsplit("/", 1)[-1].lower()
