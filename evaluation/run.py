"""Score the detectors and policy on the labelled synthetic cases.

    python -m evaluation.run              print the report
    python -m evaluation.run --cases      also list every case that went the wrong way

The cases are handwritten by the project, so results show regressions, not field accuracy.
"""
import csv
import sys
from collections.abc import Iterable
from math import sqrt
from pathlib import Path
from typing import NamedTuple

from packages.detectors.text import detect_text
from packages.detectors.url import detect_urls
from packages.policy.engine import decide

CASES = Path(__file__).with_name("cases-v1.tsv")


class Scored(NamedTuple):
    split: str
    language: str
    campaign: str
    kind: str
    harmful: bool
    concern: str
    content: str


def score(path: Path = CASES) -> list[Scored]:
    rows = []
    with path.open(encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file, delimiter="\t", quoting=csv.QUOTE_NONE):
            content = row["content"]
            out = detect_text(content) if row["kind"] == "text" else detect_urls([(content, None)], "url")
            rows.append(Scored(row["split"], row["language"], row["campaign"], row["kind"],
                               row["label"] == "harmful", decide(out.findings, out.checks).concern, content))
    return rows


def wilson(hits: int, total: int) -> tuple[float, float]:
    """95% Wilson score interval; the whole range when there is no data."""
    if not total:
        return 0.0, 1.0
    z, p = 1.96, hits / total
    middle, spread = p + z * z / (2 * total), z * sqrt(p * (1 - p) / total + z * z / (4 * total * total))
    scale = 1 + z * z / total
    return max(0.0, (middle - spread) / scale), min(1.0, (middle + spread) / scale)


def metrics(rows: Iterable[Scored]) -> dict[str, tuple[int, int]]:
    rows = list(rows)
    harmful, benign = [r for r in rows if r.harmful], [r for r in rows if not r.harmful]
    high = [r for r in rows if r.concern == "high"]
    return {
        "high-concern precision": (sum(r.harmful for r in high), len(high)),
        "harmful flagged (high or elevated)": (sum(r.concern in ("high", "elevated") for r in harmful), len(harmful)),
        "harmful rated high": (sum(r.concern == "high" for r in harmful), len(harmful)),
        "harmful shown as limited": (sum(r.concern == "limited" for r in harmful), len(harmful)),
        "benign rated high": (sum(r.concern == "high" for r in benign), len(benign)),
        "benign flagged (high or elevated)": (sum(r.concern in ("high", "elevated") for r in benign), len(benign)),
    }


def report(rows: list[Scored]) -> str:
    lines = ["| Set | Measure | Result | 95% interval |", "|---|---|---|---|"]
    holdout = [r for r in rows if r.split == "holdout"]
    groups = [("development", [r for r in rows if r.split == "dev"]), ("holdout", holdout)]
    groups += [(f"holdout, {lang} text", [r for r in holdout if r.language == lang and r.kind == "text"])
               for lang in ("en", "ur", "ur-Latn")]
    groups.append(("holdout, links", [r for r in holdout if r.kind == "url"]))
    for name, group in groups:
        for measure, (hits, total) in metrics(group).items():
            low, top = wilson(hits, total)
            value = f"{hits}/{total} ({hits / total:.0%})" if total else "no cases"
            lines.append(f"| {name} | {measure} | {value} | {low:.0%} to {top:.0%} |")
    return "\n".join(lines)


if __name__ == "__main__":
    scored = score()
    print(report(scored))
    if "--cases" in sys.argv:
        for r in scored:
            if r.harmful != (r.concern in ("high", "elevated")):
                print(f"{r.split} {r.language} {'harmful' if r.harmful else 'benign'} -> {r.concern}: {r.content}")
