"""Fit the wording model from the invented training messages.

    python -m evaluation.train            cross-validate, then write packages/detectors/wording-v1.json
    python -m evaluation.train --check    cross-validate only

Folds are split by theme, so each message is judged by a model that never saw its kind of
scam. The threshold is fixed here from those folds; holdout files are never read.
"""
import base64
import csv
import json
import random
import sys
from math import exp, sqrt
from pathlib import Path

from packages.detectors import wording
from packages.detectors.normalize import fold

DATA = Path(__file__).with_name("train-v1.tsv")
VERSION = "wording-1"
THRESHOLD = 0.6
FOLDS = 8
EPOCHS, RATE, DECAY = 40, 0.5, 2e-4

Row = tuple[dict[int, float], int]


def read(path: Path = DATA) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file, delimiter="\t", quoting=csv.QUOTE_NONE))


def fit(rows: list[Row]) -> tuple[dict[int, float], float]:
    """Logistic regression by AdaGrad, in a fixed order so results repeat."""
    order, rng = list(rows), random.Random(7)
    weights: dict[int, float] = {}
    seen: dict[int, float] = {}
    bias = 0.0
    for epoch in range(EPOCHS):
        rng.shuffle(order)
        for features, label in order:
            total = bias + sum(weights.get(k, 0.0) * v for k, v in features.items())
            error = 1 / (1 + exp(-max(-30.0, min(30.0, total)))) - label
            bias -= 0.02 * error
            for k, v in features.items():
                gradient = error * v + DECAY * weights.get(k, 0.0)
                seen[k] = seen.get(k, 1e-2) + gradient * gradient
                weights[k] = weights.get(k, 0.0) - RATE * gradient / sqrt(seen[k])
    return weights, bias


def cross_validate(rows: list[dict[str, str]], data: list[Row]) -> list[float]:
    themes = sorted({r["theme"] for r in rows})
    random.Random(7).shuffle(themes)
    fold_of = {theme: i % FOLDS for i, theme in enumerate(themes)}
    scores = [0.0] * len(rows)
    for n in range(FOLDS):
        weights, bias = fit([d for r, d in zip(rows, data) if fold_of[r["theme"]] != n])
        for i, row in enumerate(rows):
            if fold_of[row["theme"]] == n:
                total = bias + sum(weights.get(k, 0.0) * v for k, v in data[i][0].items())
                scores[i] = 1 / (1 + exp(-max(-30.0, min(30.0, total))))
    return scores


def save(weights: dict[int, float], bias: float, path: Path = wording.PATH) -> None:
    scale = max(map(abs, weights.values())) / 127
    packed = bytes(round(weights.get(k, 0.0) / scale) & 0xFF for k in range(wording.BUCKETS))
    path.write_text(json.dumps({"version": VERSION, "threshold": THRESHOLD, "bias": round(bias, 6), "scale": scale,
                                "weights": base64.b64encode(packed).decode()}, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    rows = read()
    data = [(wording.features(wording.words(fold(r["content"]))), int(r["label"] == "harmful")) for r in rows]
    scores = cross_validate(rows, data)
    for cut in (0.5, 0.55, 0.6, 0.65, 0.7):
        caught = [s >= cut for s, d in zip(scores, data) if d[1]]
        alarms = [s >= cut for s, d in zip(scores, data) if not d[1]]
        print(f"threshold {cut}: harmful {sum(caught)}/{len(caught)}, benign {sum(alarms)}/{len(alarms)}")
    if "--check" not in sys.argv:
        save(*fit(data))
