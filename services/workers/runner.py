"""Run one worker pool: `python -m services.workers.runner text` or `media`.

Logs carry job IDs, states and durations. They never carry submitted or extracted content.
"""

import logging
import os
import sys
import threading
import time
from uuid import UUID

import psycopg
import redis

from packages.contracts.intake import TextSubmission, intake_adapter
from packages.detectors.text import VERSION as text_version, detect_text
from packages.detectors.types import Check, Output
from packages.detectors.url import detect_urls
from packages.media.quarantine import Quarantine
from packages.media.sandbox import TIMEOUT, ExtractionFailed, ExtractionTimeout, extract
from packages.media.validation import MediaError, inspect
from services.workers import jobs
from services.workers.dispatcher import HEARTBEAT, stop_on_signal
from services.workers.queue import Queue

log = logging.getLogger("proofsentry.worker")


def _analyze(conn: psycopg.Connection, held: jobs.Claim) -> Output:
    if held.input_type != "image":
        row = conn.execute("SELECT content FROM assessment_inputs WHERE assessment_id=%s",
                           (held.assessment_id,)).fetchone()
        if row is None:
            raise LookupError
        submission = intake_adapter.validate_json(row[0])
        if isinstance(submission, TextSubmission):
            return detect_text(submission.text)
        return detect_urls([(submission.url, None)], "url")
    row = conn.execute("SELECT text, qr FROM extracted_content WHERE assessment_id=%s",
                       (held.assessment_id,)).fetchone()
    if row is None:
        raise LookupError
    text, codes = row
    output = Output()
    if text.strip():
        output.extend(detect_text(text, "ocr"))
    else:
        output.checks.append(Check("text_patterns", "skipped", text_version, "no_text_found"))
    for payload in codes:
        if payload.lower().startswith(("http://", "https://")):
            output.extend(detect_urls([(payload, None)], "qr"))
        else:
            embedded = detect_text(payload, "qr")
            # A short code payload is normal, and its language says nothing about the picture.
            output.findings += [f for f in embedded.findings if f.code != "CONTEXT_GAP"]
            output.checks += [c for c in embedded.checks if c.key != "text_patterns"]
    return output


def _extract(conn: psycopg.Connection, held: jobs.Claim, quarantine: Quarantine) -> None:
    row = conn.execute("SELECT object_key FROM assessment_inputs WHERE assessment_id=%s",
                       (held.assessment_id,)).fetchone()
    if row is None:
        raise LookupError
    result = extract(inspect(quarantine.get(row[0])), min(TIMEOUT, max(1, held.seconds_left - 2)))
    spent = jobs.complete_extraction(conn, held, result.text, result.qr, result.checks)
    if spent:
        quarantine.remove(spent)


def process(conn: psycopg.Connection, job_id: UUID, quarantine: Quarantine | None = None) -> str:
    """Handle one reference. Duplicates and stale references are expected and ignored."""
    held = jobs.claim(conn, job_id)
    if held is None:
        return "ignored"
    started = time.monotonic()
    code = "done"
    try:
        if held.detector_key == "image":
            if quarantine is None:
                raise RuntimeError("Media job reached a pool without quarantine access")
            _extract(conn, held, quarantine)
        else:
            code = "done" if jobs.complete(conn, held, _analyze(conn, held)) else "superseded"
    except (LookupError, MediaError, ExtractionFailed, FileNotFoundError) as exc:
        code = f"rejected_{type(exc).__name__}"
        jobs.fail(conn, held, code, transient=False)
    except ExtractionTimeout:
        code = "extraction_timeout"
        jobs.fail(conn, held, code, transient=False)
    except psycopg.Error:
        raise  # The lease expires and another attempt follows.
    except Exception as exc:  # A detector bug must end in an honest gap, never a silent stall.
        code = f"error_{type(exc).__name__}"
        jobs.fail(conn, held, code, transient=True)
    log.info("job=%s kind=%s attempt_result=%s ms=%d", job_id, held.detector_key, code,
             (time.monotonic() - started) * 1000)
    return code


def run(pool: str, stop: threading.Event) -> None:
    queue = Queue()
    quarantine = Quarantine() if pool == "media" else None
    while not stop.is_set():
        try:
            with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
                while not stop.is_set():
                    HEARTBEAT.touch()
                    job_id = queue.receive(pool)
                    if job_id is not None:
                        process(conn, job_id, quarantine)
        except (psycopg.Error, redis.RedisError) as exc:
            log.error("worker_error type=%s", type(exc).__name__)
            stop.wait(1)


if __name__ == "__main__":
    if sys.argv[1:] not in (["text"], ["media"]):
        raise SystemExit("usage: python -m services.workers.runner text|media")
    logging.basicConfig(level="INFO", format="%(asctime)s %(name)s %(levelname)s %(message)s")
    run(sys.argv[1], stop_on_signal())
