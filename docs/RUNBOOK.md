# Operations runbook

For the Compose stack in this repository. Run the commands from the repository root with `POSTGRES_PASSWORD` set.

## Is it healthy?

`docker compose ps` shows each service as healthy. The API is healthy when it can use its database and storage. Each worker is healthy when it has finished a pass in the last minute.

`docker compose logs SERVICE` shows job identifiers, outcomes and durations, never submitted content. There is no metrics export or alerting yet.

| Symptom | Likely cause | Action |
|---|---|---|
| New checks return 503 | Queue is full, or the database is down | Check `dispatcher`, `text-worker` and `media-worker`. The full-queue limit is `MAX_QUEUE_DEPTH`, 200 by default. |
| Checks stay queued, then finish as partial | A worker or Redis is down | Restart it. The dispatcher sends unfinished jobs again. Any check ends within 30 seconds. |
| Screenshot checks always miss the text | Tesseract or its language data is missing | Rebuild `media-worker`. |
| New checks return 429 | Address limit at the edge, or 10 checks in one guest session | Wait. The limits are in `infra/nginx.conf` and `services/api/assessments.py`. |
| Deletions stay pending | `lifecycle` is down | Restart it. Requests are stored in the database and resume. |

Redis holds no unique data. If it is lost, start it again and the database refills it.

## Stop taking new checks

Set `ENABLE_ASSESSMENT_INTAKE=0` and run `docker compose up --detach api`. Existing results stay readable and deletable.

## Back up

Take both files each time. Keep the ledger apart from the database backup, and export it more often than you back up.

```sh
docker compose exec -T db pg_dump -U proofsentry -Fc proofsentry > proofsentry.dump
docker compose exec -T lifecycle python -m services.workers.lifecycle export > ledger.jsonl
```

The dump contains private content. Encrypt it and delete it within 30 days. The ledger holds identifiers only and covers 31 days.

## Restore

A backup can contain checks that people have since deleted. Apply the ledger before anyone can read the restored data.

```sh
# 1. Save the newest ledger if the old database still runs, then stop everything that serves or processes data.
docker compose exec -T lifecycle python -m services.workers.lifecycle export > ledger.jsonl
docker compose stop edge api dispatcher text-worker media-worker lifecycle

# 2. Restore the backup.
docker compose exec -T db pg_restore -U proofsentry -d proofsentry --clean --if-exists < proofsentry.dump

# 3. Bring the schema up to date, then delete again everything in the ledger.
docker compose run --rm migrate
docker compose run --rm --no-deps -T lifecycle python -m services.workers.lifecycle replay - < ledger.jsonl

# 4. Check that the last line says replayed=N, then start serving.
docker compose up --detach --wait
```

If the newest ledger is lost, deletions made after the last export cannot be repeated. Do not serve the restored data. Start with an empty database instead: guest results last only 24 hours.
