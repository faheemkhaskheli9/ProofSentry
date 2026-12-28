"""Fold obfuscated text for matching while keeping a map to the original offsets."""

import unicodedata
from dataclasses import dataclass

# Arabic keyboard variants that Urdu writers and scammers use interchangeably.
_ARABIC = str.maketrans({"ي": "ی", "ى": "ی", "ك": "ک", "ه": "ہ", "ة": "ہ", "ھ": "ھ", "ۃ": "ہ", "ۀ": "ہ"})
# Letters from other scripts that look like Latin ones.
LOOKALIKES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "ո": "n", "ս": "u", "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "ӏ": "l", "ɡ": "g",
    "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "τ": "t", "υ": "u", "ı": "i",
    "ß": "b", "ł": "l", "ø": "o", "đ": "d",
})


def _fold(char: str) -> str:
    out = []
    for c in unicodedata.normalize("NFKD", char):
        category = unicodedata.category(c)
        if category in {"Mn", "Me", "Cf"}:
            continue
        digit = unicodedata.decimal(c, None)
        if digit is not None:
            out.append(str(digit))
        elif c.isspace():
            out.append("\n" if c in "\n\r\u2028\u2029" else " ")
        else:
            out.append(c.casefold().translate(LOOKALIKES).translate(_ARABIC))
    return "".join(out).replace("’", "'").replace("‘", "'").replace("“", '"').replace("”", '"')


def fold(text: str) -> str:
    return "".join(map(_fold, text))


@dataclass(frozen=True)
class Folded:
    text: str
    offsets: tuple[int, ...]

    def span(self, start: int, end: int) -> tuple[int, int]:
        return self.offsets[start], self.offsets[end - 1] + 1


def fold_with_offsets(text: str) -> Folded:
    chars, offsets = [], []
    for index, char in enumerate(text):
        for folded in _fold(char):
            chars.append(folded)
            offsets.append(index)
    return Folded("".join(chars), tuple(offsets))
