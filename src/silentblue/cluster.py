"""Deterministic cross-file clustering and distribution summaries."""

from __future__ import annotations

import hashlib
import re
from collections import Counter

from silentblue.models import Finding

_STR_LIT = re.compile(r"""(['"])(?:\\.|(?!\1).)*\1""")
_NUM_LIT = re.compile(r"\b\d+(?:\.\d+)?\b")
_WS = re.compile(r"\s+")
_CALL = re.compile(r"([A-Za-z_][\w.]*)\s*\(")


def normalized_sink_shape(snippet: str, rule_id: str = "") -> str:
    """Reduce a snippet to a stable structural key for grouping recurring patterns."""

    text = snippet.strip()
    if not text:
        return rule_id or "empty"
    if rule_id == "hardcoded-secret":
        # Group by the assigned key name if present, never the secret value.
        key = re.match(r"^\s*([A-Za-z_][\w.-]*)\s*[:=]", text)
        return f"secret:{key.group(1).lower()}" if key else "secret"
    scrubbed = _STR_LIT.sub("STR", text)
    scrubbed = _NUM_LIT.sub("N", scrubbed)
    scrubbed = _WS.sub(" ", scrubbed).strip()
    calls = _CALL.findall(scrubbed)
    if calls:
        tail = [name.rsplit(".", 1)[-1].lower() for name in calls[:3]]
        return f"{rule_id}:{'+'.join(tail)}"
    return f"{rule_id}:{scrubbed[:48].lower()}"


def cluster_key_for(finding: Finding) -> str:
    """Return a human-readable grouping key for ``finding``."""

    role = finding.role or "product"
    shape = normalized_sink_shape(finding.snippet, finding.rule_id)
    if finding.advisory_id:
        return f"{finding.rule_id}|{role}|{finding.advisory_id}"
    return f"{finding.rule_id}|{role}|{shape}"


def cluster_id_for(key: str) -> str:
    """Return a stable ``cl1_`` identifier for ``key``."""

    return "cl1_" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]


def assign_clusters(findings: list[Finding]) -> list[Finding]:
    """Attach ``cluster_id`` and ``cluster_key`` to every finding without dropping rows."""

    updated: list[Finding] = []
    for finding in findings:
        key = cluster_key_for(finding)
        cid = cluster_id_for(key)
        if finding.cluster_id == cid and finding.cluster_key == key:
            updated.append(finding)
        else:
            updated.append(finding.model_copy(update={"cluster_id": cid, "cluster_key": key}))
    return updated


def path_bucket(path: str) -> str:
    """Top-level directory (or ``<root>``) for distribution summaries."""

    portable = path.replace("\\", "/").lstrip("./")
    if "/" not in portable:
        return "<root>"
    return portable.split("/", 1)[0]


def file_ext(path: str) -> str:
    """Normalized lowercase extension, or ``<none>`` for extensionless files."""

    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    if "." not in name or name.startswith(".") and name.count(".") == 1:
        return "<none>"
    return "." + name.rsplit(".", 1)[-1].lower()


def distribution(findings: list[Finding]) -> list[dict[str, object]]:
    """Return sorted counts by (role, verdict, rule_id, ext, path_bucket)."""

    counts: Counter[tuple[str, str, str, str, str]] = Counter()
    for item in findings:
        counts[
            (
                item.role or "product",
                item.verdict,
                item.rule_id,
                file_ext(item.file),
                path_bucket(item.file),
            )
        ] += 1
    return [
        {
            "role": role,
            "verdict": verdict,
            "rule_id": rule_id,
            "ext": ext,
            "path_bucket": bucket,
            "count": count,
        }
        for (role, verdict, rule_id, ext, bucket), count in counts.most_common()
    ]
