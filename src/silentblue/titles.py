"""Short finding titles. A title is one line. Packages and evidence stay in the body."""

from __future__ import annotations

import re

_GENERIC = re.compile(
    r"(?i)^(?:control gap|cited control gap|observation|source review|missing control|a control gap)\.?$"
)
_LIMIT = 80


def specific_title(title: str, *, rule_id: str, file: str, description: str) -> str:
    """One line that names the defect. A generic or list-length title is replaced."""

    body = " ".join(title.split())
    if body and not _GENERIC.match(body) and len(body) <= _LIMIT and body.count(",") < 3:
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
    label = " ".join(part for part in rule_id.replace("_", " ").split("-") if part)
    text = f"{label} in {name}" if name else label or "Finding"
    return _clip(text[:1].upper() + text[1:])


def _first(text: str) -> str:
    body = " ".join(text.split())
    if not body:
        return ""
    piece = re.split(r"(?<=[.!?])\s", body, maxsplit=1)[0]
    return piece.strip(" .")


def _clip(text: str) -> str:
    if len(text) <= _LIMIT:
        return text
    room = text[: _LIMIT - 3].rsplit(" ", 1)[0]
    return (room or text[: _LIMIT - 3]).rstrip() + "..."
