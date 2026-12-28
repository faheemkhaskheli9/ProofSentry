"""A compact wording model: does this message read like the scam examples it was fitted on?

Logistic regression over hashed word and letter-group counts. It runs on the CPU in
milliseconds, calls nothing, and only ever adds one medium finding; the policy engine
never lets that finding alone reach the highest concern. Fit it with evaluation/train.py.
"""

import base64
import json
import re
from collections import Counter
from collections.abc import Iterator
from functools import cache
from math import exp, log, sqrt
from pathlib import Path
from zlib import crc32

CODE = "SCAM_LIKE_WORDING"
LIMIT = ("A small model's estimate from invented examples, not proof. "
         "It also reacts to some genuine messages about money, codes or deliveries.")
BUCKETS = 1 << 16
MIN_WORDS = 4
MAX_WORDS = 1500  # bounds the work on very long pastes
PATH = Path(__file__).with_name("wording-v1.json")
_LINK = re.compile(r"(?:https?://|www\.)\S+|\b[\w-]{1,63}(?:\.[\w-]{1,63})+(?:/\S*)?")  # links have their own checks
_WORD = re.compile(r"\w+")
_SENTENCE = re.compile(r"[^.!?\n۔؟]+")


def words(folded: str) -> list[str]:
    return [re.sub(r"\d", "0", w)[:40] for w in _WORD.findall(_LINK.sub(" ", folded))[:MAX_WORDS]]


def _groups(tokens: list[str]) -> Iterator[Iterator[str]]:
    yield (f"w {t}" for t in (*tokens, *(f"{a} {b}" for a, b in zip(tokens, tokens[1:]))))
    yield (f"c {padded[i:i + n]}" for padded in (f" {t} " for t in tokens)
           for n in range(2, 6) for i in range(max(1, len(padded) - n + 1)))


def features(tokens: list[str]) -> dict[int, float]:
    """Hashed counts; words and letter groups carry equal weight whatever the length."""
    out: dict[int, float] = {}
    for group in _groups(tokens):
        counts = Counter(crc32(name.encode()) % BUCKETS for name in group)
        values = {k: 1 + log(n) for k, n in counts.items()}
        norm = sqrt(sum(v * v for v in values.values())) or 1.0
        for k, v in values.items():
            out[k] = out.get(k, 0.0) + v / norm
    return out


class Model:
    def __init__(self, path: Path = PATH):
        data = json.loads(path.read_text(encoding="utf-8"))
        packed = base64.b64decode(data["weights"])
        if len(packed) != BUCKETS:
            raise ValueError("Wording model has the wrong size")
        self.version: str = data["version"]
        self.threshold: float = data["threshold"]
        self._bias: float = data["bias"]
        self._weights = [(b - 256 if b > 127 else b) * data["scale"] for b in packed]

    def _sum(self, tokens: list[str]) -> float:
        return self._bias + sum(self._weights[k] * v for k, v in features(tokens).items())

    def probability(self, folded: str) -> float:
        return 1 / (1 + exp(-max(-30.0, min(30.0, self._sum(words(folded))))))

    def find(self, folded: str) -> tuple[int, int] | None:
        """The most scam-like sentence, when the whole message passes the threshold."""
        if len(words(folded)) < MIN_WORDS or self.probability(folded) < self.threshold:
            return None
        parts = [m.span() for m in _SENTENCE.finditer(folded) if words(m.group())][:60]
        if not parts:
            return None
        start, end = max(parts, key=lambda s: self._sum(words(folded[s[0]:s[1]])))
        while folded[start].isspace():
            start += 1
        while folded[end - 1].isspace():
            end -= 1
        return start, end


@cache
def model() -> Model:
    return Model()
