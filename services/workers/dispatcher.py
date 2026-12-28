"""Publish committed outbox rows and keep the hard deadline."""

import logging
import os
import signal
import threading
import time
from pathlib import Path

import psycopg
import redis

from services.workers import jobs
from services.workers.queue import Queue

log = logging.getLogger("proofsentry.dispatcher")
HEARTBEAT = Path(os.environ.get("HEARTBEAT_FILE", "/tmp/heartbeat"))


def publish_pending(conn: psycopg.Connection, queue: Queue, limit: int = 100) -> int:
    """Mark rows only after Redis accepts them. A crash in between repeats a harmless reference."""
    with conn.transaction():
        rows = conn.execute(
            "SELECT o.job_id, j.detector_key FROM job_outbox o JOIN jobs j ON j.id=o.job_id "
            "WHERE o.published_at IS NULL AND o.available_at <= clock_timestamp() "
            "ORDER BY o.available_at LIMIT %s FOR UPDATE OF o SKIP LOCKED", (limit,)).fetchall()
        for job_id, detector_key in rows:
            queue.publish(detector_key, job_id)
        if rows:
            conn.execute("UPDATE job_outbox SET published_at=clock_timestamp() WHERE job_id = ANY(%s)",
                         ([row[0] for row in rows],))
        return len(rows)


def run(stop: threading.Event, interval: float = 0.2) -> None:
    queue, housekeeping = Queue(), 0.0
    while not stop.is_set():
        try:
            with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
                while not stop.is_set():
                    # Deadlines come first so that a Redis outage cannot hold them back.
                    if time.monotonic() - housekeeping >= 1:
                        overdue, recovered = jobs.expire_overdue(conn), jobs.recover_leases(conn)
                        if overdue or recovered:
                            log.warning("deadline=%d republished=%d", overdue, recovered)
                        housekeeping = time.monotonic()
                        HEARTBEAT.touch()
                    if not publish_pending(conn, queue):
                        stop.wait(interval)
        except (psycopg.Error, redis.RedisError) as exc:
            log.error("dispatch_error type=%s", type(exc).__name__)
            stop.wait(1)


def stop_on_signal() -> threading.Event:
    stop = threading.Event()
    for name in (signal.SIGTERM, signal.SIGINT):
        signal.signal(name, lambda *_: stop.set())
    return stop


if __name__ == "__main__":
    logging.basicConfig(level="INFO", format="%(asctime)s %(name)s %(levelname)s %(message)s")
    run(stop_on_signal())
