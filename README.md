# ProofSentry

International, privacy-first fraud prevention and digital trust decision support.

ProofSentry helps people recognize suspicious messages, links, QR codes, impersonation and potentially manipulated media before taking risky actions. It provides evidence, uncertainty and practical verification guidance—not guarantees of safety or authenticity.

## Run it

You need [Docker](https://docs.docker.com/get-started/get-docker/).

1. Start everything:

   ```sh
   export POSTGRES_PASSWORD=choose-any-local-password
   docker compose up --build --wait
   ```

2. Open <http://localhost:8080>. Paste a message or link, or add a screenshot. The app is in English, Urdu and Roman Urdu.
3. Stop with `docker compose down`. Add `--volumes` to erase the data too.

Use invented content only. This setup has no TLS or encryption at rest and is not ready for real submissions.

## Status

The MVP works locally: checks for text, links and screenshots (including text and QR codes inside them), an explained result, next steps, corrections, feedback and deletion.

Before a public pilot it still needs:

- Testing on real messages. Detection meets its targets on invented messages only. See the [evaluation report](docs/EVALUATION.md).
- An independent benchmark. The current examples are invented and few.
- Review of the Urdu and Roman Urdu wording by fluent speakers, and of the local help contacts, which stay hidden until reviewed.
- Legal review of retention, a usability study, and hosting with TLS, encryption at rest and separate database roles.

Audio and video screening, business verification, mobile apps and community reporting come later.

## Documentation

- [Product requirements](docs/PRD.md), [technical requirements](docs/TRD.md) and [system design](docs/SYSTEM_DESIGN.md)
- [Evaluation report](docs/EVALUATION.md)
- [Operations runbook](docs/RUNBOOK.md)
- [Threat model](docs/THREAT_MODEL.md) and [privacy inventory](docs/PRIVACY_INVENTORY.md)

## Develop

| Path | Contents |
|---|---|
| `apps/web` | Next.js app |
| `services/api` | FastAPI service |
| `services/workers` | Dispatcher, text and picture workers, expiry and deletion |
| `services/db/migrations` | SQL migrations. Never edit one that has been applied. |
| `packages` | Contracts, detectors, picture handling, result policy and guidance |
| `evaluation` | Labeled examples, accuracy report and load check |

Backend checks, with Python 3.12:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
ruff check .
python -m unittest discover
python -m evaluation.run
```

Tests that need a service are skipped unless it is available. Point `TEST_DATABASE_URL` at a disposable PostgreSQL 16 database and `TEST_REDIS_URL` at a disposable Redis, and install Tesseract with its `eng` and `urd` data.

Web checks, with Node 22 or later, in `apps/web`:

```sh
npm ci
npm run lint
npm run build
npm run typecheck
npx playwright install chromium
npm run e2e
```

The last command needs the stack running at <http://localhost:8080>.

After changing the intake models, regenerate the schema with `python -m packages.contracts.schema > packages/contracts/intake-v1.schema.json`.

## License

[MIT](LICENSE)
