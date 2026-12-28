# Evaluation report and model card

**Result: detection meets the launch targets on invented messages.** On a sealed set of 240 messages it flagged 98% of the harmful ones (target: at least 80%), and every high-concern result was harmful (target: at least 95%). It has not been tested on real messages, so expect lower results in real use.

## What is evaluated

Three versioned parts work together:

- **Rules** (`text-4`, `packages/detectors`) look for signals such as an urgent request for a one-time code.
- **A wording model** (`wording-1`, `packages/detectors/wording.py`) compares the wording of a message with known scam and ordinary messages. It is a small logistic regression over words, word pairs and short letter groups. It is not a language model, and it runs locally.
- **The policy** (`policy-3`, `packages/policy`) turns signals into high, elevated, limited or inconclusive concern, with the reasons.

The wording model can raise a result to elevated at most. High concern always needs the rules. Results never show a probability or say that something is safe.

Intended use: help a person decide what to verify next. Not intended for automatic blocking, accusations against a person, or decisions about credit, employment or law.

## Data

Every message is invented. Automated writers produced the training messages and the v2 and v3 sets. No native speaker has reviewed the Urdu or Roman Urdu.

| File | Rows | Use |
|---|---|---|
| `train-v1.tsv` | 1,310 | Trains the wording model. Includes the v1 and v2 development messages |
| `cases-v3.tsv` | 240 | **Main result.** Written separately, without access to this project, and scored once after the detector was frozen |
| `cases-v2-holdout.tsv` | 150 | Second check. The same writer's other 150 messages are in the training file, so results lean favourable |
| `cases-v1.tsv` | 121 | Regression check. Written alongside the first rules |

The training threshold (0.6) was chosen from cross-validation, with each kind of scam held out in turn.

## Results

| v3 measure | Result | 95% interval | Target | Met? |
|---|---|---|---|---|
| High-concern results that are harmful | 38/38 (100%) | 91% to 100% | at least 95% | Yes, but the interval reaches below 95% |
| Harmful messages flagged (high or elevated) | 117/120 (98%) | 93% to 99% | at least 80% | Yes |
| Benign messages rated high | 0/120 (0%) | 0% to 3% | at most 2% | Yes, but the interval reaches above 2% |

| v3 language | Harmful flagged | 95% interval | Benign flagged |
|---|---|---|---|
| English | 40/40 (100%) | 91% to 100% | 0/40 |
| Urdu | 39/40 (98%) | 87% to 100% | 1/40 |
| Roman Urdu | 38/40 (95%) | 83% to 99% | 3/40 |

Only 38 of the 120 harmful messages (32%) were rated high. Two were shown as limited concern, which is the worst kind of miss.

| Earlier set | Harmful flagged | High-concern precision | Benign flagged |
|---|---|---|---|
| v2 holdout | 74/75 (99%) | 11/12 (92%) | 10/75 (13%) |
| v1 holdout | 38/39 (97%) | 14/14 (100%) | 4/39 (10%) |
| v1 holdout, links only | 6/6 (100%) | 1/1 | 0/6 |

The v1 and v2 holdouts were scored more than once during development. Before the wording model was added, the rules alone flagged 41 of 75 harmful v2 messages (55%).

## How far to trust this

- **Cross-validation is less flattering.** On kinds of scam missing from its training data, the wording model alone flagged 479 of 634 harmful messages (76%) and wrongly flagged 115 of 676 benign ones (17%). Many of those benign messages were written to resemble scams.
- **Machine-written messages may resemble each other.** The model may partly recognise that style. Leaving out the v3 messages most similar to the training data still gives 103 of 106 harmful flagged, but that does not rule the effect out.
- **An independent set of real, consented messages is needed** before relying on these numbers.

Run `python -m evaluation.run` for every measure, or add `--cases` to list the errors. Run `python -m evaluation.train --check` to repeat the cross-validation.

## Known limits

- One strong signal alone gives elevated concern, not high. This is deliberate and lowers the share rated high.
- The wording model ignores messages under 4 words and languages other than English, Urdu and Roman Urdu. Those languages are reported as not covered.
- Genuine messages about payments, deliveries or accounts can be flagged as elevated.
- Text recognition can silently "correct" a lookalike address: `paypa1.com` was read as `paypal.com`. People can correct the extracted text.
- Reading Urdu text in screenshots has not been measured.
- Links are judged by their spelling and structure only. They are never opened or checked against a reputation service. Only 12 link examples were tested.

## Speed

One check a second for 15 minutes (900 checks) on a single development machine, without containers:

| Kind | Checks | 95% finished within | Target |
|---|---|---|---|
| Text | 528 | 0.33 s | 5 s |
| Link | 230 | 0.33 s | 15 s |
| Screenshot | 142 | 0.89 s | 15 s |

All of them finished. Link checks always end as partial, because no reputation service is connected. Hosted speed has not been measured.

Repeat it with `python -m evaluation.load` against a running API.
