"""Short finding titles without trailing sentence periods."""

from __future__ import annotations

import re

_GENERIC = re.compile(
    r"(?i)^(?:control gap|cited control gap|observation|source review|boundary review|"
    r"missed controls|missing control|a control gap|security issue|vulnerability)\.?$"
)
_LIMIT = 80


def clean_title(text: str) -> str:
    """Normalize whitespace and strip any trailing period (preserving '...' ellipsis)."""

    body = " ".join(text.split()).strip()
    while body.endswith(".") and not body.endswith("..."):
        body = body[:-1].rstrip()
    return body


def specific_title(title: str, *, rule_id: str, file: str, description: str) -> str:
    """One line that names the defect, with no trailing period."""

    body = clean_title(title)
    if (
        body
        and not _GENERIC.match(body)
        and len(body) <= _LIMIT
        and body.count(",") < 3
        and " is named by " not in body.lower()
    ):
        return body
    sentence = _first(description)
    if (
        sentence
        and not _GENERIC.match(sentence)
        and sentence.count(",") < 3
        and "advisories are" not in sentence.lower()
    ):
        return _clip(sentence)
    name = file.replace("\\", "/").rsplit("/", 1)[-1] or file
    cleaned_rule = re.sub(r"^assessment-", "", rule_id)
    label = " ".join(part for part in cleaned_rule.replace("_", " ").split("-") if part)
    text = f"{label} in {name}" if name else label or "Finding"
    return _clip(clean_title(text[:1].upper() + text[1:]))


def _first(text: str) -> str:
    body = " ".join(text.split())
    if not body:
        return ""
    piece = re.split(r"(?<=[.!?])\s", body, maxsplit=1)[0]
    return clean_title(piece.rstrip("!?"))


def _clip(text: str) -> str:
    if len(text) <= _LIMIT:
        return clean_title(text)
    room = text[: _LIMIT - 3].rsplit(" ", 1)[0]
    return (room or text[: _LIMIT - 3]).rstrip(" .") + "..."
