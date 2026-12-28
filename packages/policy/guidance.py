"""Versioned guidance text and support resources. Never built from submitted content."""

import json
from datetime import date, timedelta
from pathlib import Path

_HERE = Path(__file__).parent
DATA = json.loads((_HERE / "guidance-v1.json").read_text("utf-8"))
RESOURCES = json.loads((_HERE / "resources-v1.json").read_text("utf-8"))
VERSION: str = DATA["version"]
LOCALES = ("en", "ur", "ur-Latn")


def pick(locale: str) -> str:
    """Match a requested tag to a published translation, falling back to English."""
    folded = locale.casefold()
    if folded.startswith(("ur-latn", "ur_latn")):
        return "ur-Latn"
    return "ur" if folded.split("-")[0] == "ur" else "en"


def label(section: str, code: str, locale: str) -> str:
    entry = DATA[section].get(code)
    return entry[pick(locale)] if entry else code.replace("_", " ").capitalize()


def recovery(locale: str) -> list[dict]:
    tag = pick(locale)
    return [{"id": r["id"], "title": r["title"][tag], "steps": [s[tag] for s in r["steps"]]} for r in DATA["recovery"]]


def resources(country: str, today: date, data: dict = RESOURCES) -> list[dict]:
    """Withhold anything unreviewed or stale instead of guessing."""
    oldest = today - timedelta(days=data["max_review_age_days"])
    return [{k: e[k] for k in ("id", "type", "name", "url", "reviewed_on")} for e in data["entries"]
            if e["country"] == country and e["review_status"] == "approved" and e["reviewed_on"]
            and oldest <= date.fromisoformat(e["reviewed_on"]) <= today]
