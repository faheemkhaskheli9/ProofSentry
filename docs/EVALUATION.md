# Evaluation report and model card

**Result: detection misses one launch target.** On holdout examples the rules flag 74% of harmful messages. The target is at least 80%.

## What is evaluated

The system uses fixed, versioned rules (`text-2`, `packages/detectors` and `packages/policy`). There is no trained model and no language model. The rules look for combinations of signals, such as an urgent request for a one-time code, and return high, elevated, limited or inconclusive concern with the reasons. They never return a probability or say that something is safe.

Intended use: help a person decide what to verify next. Not intended for automatic blocking, accusations against a person, or decisions about credit, employment or law.

## Data

`evaluation/cases-v1.tsv` holds 121 invented examples in English, Urdu, Roman Urdu and links: 43 for development and 78 held out. The same author wrote the examples and the rules, so these numbers are likely to be optimistic. They are a regression check, not an estimate of accuracy on real messages.

## Results

| Holdout measure | Result | 95% interval | Target | Met? |
|---|---|---|---|---|
| High-concern results that are harmful | 9/9 (100%) | 70% to 100% | at least 95% | Too few examples to tell |
| Harmful examples flagged (high or elevated) | 29/39 (74%) | 59% to 85% | at least 80% | **No** |
| Benign examples rated high | 0/39 (0%) | 0% to 9% | at most 2% | Too few examples to tell |

Only 9 of 39 harmful examples (23%) were rated high. Another 9 were shown as limited concern, which is the most harmful kind of miss. Three of 39 benign examples (8%) were flagged as elevated.

| Holdout group | Harmful flagged | 95% interval |
|---|---|---|
| English text | 13/18 (72%) | 49% to 88% |
| Urdu text | 5/7 (71%) | 36% to 92% |
| Roman Urdu text | 5/8 (62%) | 31% to 86% |
| Links | 6/6 (100%) | 61% to 100% |

The rules were adjusted once, using development misses only. Development recall rose from 19/23 to 23/23. Holdout recall did not change, so the adjustment did not carry over to unseen wording. Treat that as a sign that adding phrases will not close the gap. A larger independent benchmark should come first.

Run `python -m evaluation.run` for every measure, or add `--cases` to list the errors.

## Known limits

- One strong signal alone gives elevated concern, not high. This is deliberate and lowers the share rated high.
- Text recognition can silently "correct" a lookalike address: `paypa1.com` was read as `paypal.com`. People can correct the extracted text.
- Reading Urdu text in screenshots has not been measured.
- Links are judged by their spelling and structure only. They are never opened or checked against a reputation service.
- Languages other than English, Urdu and Roman Urdu are reported as not covered.

## Speed

One check a second for 15 minutes (900 checks) on a single development machine, without containers:

| Kind | Checks | 95% finished within | Target |
|---|---|---|---|
| Text | 528 | 0.33 s | 5 s |
| Link | 230 | 0.33 s | 15 s |
| Screenshot | 142 | 0.89 s | 15 s |

All of them finished. Link checks always end as partial, because no reputation service is connected. Hosted speed has not been measured.

Repeat it with `python -m evaluation.load` against a running API.
