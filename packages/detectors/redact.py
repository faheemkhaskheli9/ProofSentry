"""Shorten and mask excerpts before anything derived from evidence is stored."""

import re

_PATTERNS = (
    (re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+"), "[email]"),
    (re.compile(r"(?i)\b(?:https?|hxxps?)://\S+|\bwww\.\S+"), "[link]"),
    (re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9 ]{10,34}\b"), "[account]"),
    (re.compile(r"\+?\d(?:[\s().-]?\d){3,}"), "[number]"),
)
LIMIT = 140


def redact(text: str, limit: int = LIMIT) -> str:
    for pattern, label in _PATTERNS:
        text = pattern.sub(label, text)
    text = " ".join(text.split())
    # Bidirectional controls could reorder the surrounding interface.
    text = re.sub(r"[\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\x00-\x1f\x7f]", "", text)
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"
