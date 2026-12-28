"""Expiry, deletion and restore replay.

    python -m services.workers.lifecycle run
    python -m services.workers.lifecycle export > ledger.jsonl
    python -m services.workers.lifecycle replay ledger.jsonl
"""

import json
import logging
import os
import sys
import threading
from contextlib import nullcontext
from typing import TextIO
from uuid import UUID

import psycopg

from packages.media.quarantine import Quarantine
from services.workers.dispatcher import HEARTBEAT, stop_on_signal

log = logging.getLogger("proofsentry.lifecycle")
ORPHAN_SECONDS = 120
AUDIT_DAYS = 30


def process_deletions(conn: psycopg.Connection, quarantine: Quarantine, limit: int = 50) -> int:
    """Remove every revision named in the ledger, files first, then record completion."""
    done = 0
    for _ in range(limit):
        with conn.transaction():
            row = conn.execute(
                "SELECT id, root_id FROM deletion_ledger WHERE state='requested' ORDER BY requested_at "
                "LIMIT 1 FOR UPDATE SKIP LOCKED").fetchone()
            if row is None:
                break
            ledger_id, root_id = row
            subjects = [r[0] for r in conn.execute(
                "SELECT id FROM assessments WHERE root_id=%s FOR UPDATE", (root_id,))]
            for key, in conn.execute("SELECT object_key FROM assessment_inputs WHERE assessment_id = ANY(%s) "
                                     "AND object_key IS NOT NULL", (subjects,)).fetchall():
                quarantine.remove(key)
            conn.execute("DELETE FROM assessments WHERE root_id=%s", (root_id,))
            conn.execute("UPDATE deletion_ledger SET state='completed', completed_at=clock_timestamp() WHERE id=%s",
                         (ledger_id,))
            conn.execute("INSERT INTO audit_events (event, subject_id) VALUES ('deletion_completed', %s)",
                         (ledger_id,))
        done += 1
    return done


def purge_expired(conn: psycopg.Connection, quarantine: Quarantine, limit: int = 500) -> dict[str, int]:
    """Apply every retention limit. Running it twice is harmless."""
    counts = {}
    with conn.transaction():
        rows = conn.execute(
            "DELETE FROM assessment_inputs WHERE assessment_id IN (SELECT i.assessment_id FROM assessment_inputs i "
            "JOIN assessments a ON a.id=i.assessment_id WHERE LEAST(i.expires_at, a.expires_at) <= clock_timestamp() "
            "LIMIT %s FOR UPDATE OF i SKIP LOCKED) RETURNING object_key",
            (limit,)).fetchall()
        counts["inputs"] = len(rows)
    for key, in rows:
        if key:
            quarantine.remove(key)
    for name, table, key, condition in (
        ("extracted", "extracted_content", "assessment_id", "expires_at <= clock_timestamp()"),
        ("assessments", "assessments", "id", "expires_at <= clock_timestamp()"),
        ("guests", "guest_principals", "id", "expires_at <= clock_timestamp()"),
        ("ledger", "deletion_ledger", "id", "state='completed' AND replay_until <= clock_timestamp()"),
        ("audit", "audit_events", "id", f"occurred_at <= clock_timestamp() - interval '{AUDIT_DAYS} days'"),
    ):
        # Names above are constants, never input.
        counts[name] = conn.execute(
            f"DELETE FROM {table} WHERE {key} IN (SELECT {key} FROM {table} WHERE {condition} "
            "LIMIT %s FOR UPDATE SKIP LOCKED)", (limit,)).rowcount
    return counts


def sweep_orphans(conn: psycopg.Connection, quarantine: Quarantine, age: float = ORPHAN_SECONDS) -> int:
    """Remove files with no database row: finished, canceled or never committed uploads."""
    removed = 0
    for key in list(quarantine.older_than(age)):
        if conn.execute("SELECT 1 FROM assessment_inputs WHERE object_key=%s", (key,)).fetchone() is None:
            quarantine.remove(key)
            removed += 1
    return removed


def export_ledger(conn: psycopg.Connection, out: TextIO) -> int:
    rows = conn.execute("SELECT root_id, owner_id, subject_ids, requested_at, replay_until FROM deletion_ledger "
                        "WHERE replay_until > clock_timestamp() ORDER BY requested_at").fetchall()
    for root_id, owner_id, subject_ids, requested_at, replay_until in rows:
        out.write(json.dumps({
            "root_id": str(root_id), "owner_id": str(owner_id), "subject_ids": [str(s) for s in subject_ids],
            "requested_at": requested_at.isoformat(), "replay_until": replay_until.isoformat()}) + "\n")
    return len(rows)


def replay_ledger(conn: psycopg.Connection, source: TextIO, quarantine: Quarantine) -> int:
    """After restoring a backup, delete again everything people had already deleted."""
    with conn.transaction():
        for line in source:
            if not line.strip():
                continue
            entry = json.loads(line)
            conn.execute(
                "INSERT INTO deletion_ledger (root_id, owner_id, subject_ids, requested_at, replay_until) "
                "VALUES (%s,%s,%s,%s,%s) ON CONFLICT (root_id) DO UPDATE SET state='requested', completed_at=NULL",
                (UUID(entry["root_id"]), UUID(entry["owner_id"]), [UUID(s) for s in entry["subject_ids"]],
                 entry["requested_at"], entry["replay_until"]))
    done = 0
    while count := process_deletions(conn, quarantine):
        done += count
    return done


def run(stop: threading.Event, interval: float = 5) -> None:
    quarantine = Quarantine()
    while not stop.is_set():
        try:
            with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
                while not stop.is_set():
                    deleted = process_deletions(conn, quarantine)
                    counts = purge_expired(conn, quarantine) | {
                        "deletions": deleted, "orphans": sweep_orphans(conn, quarantine)}
                    if any(counts.values()):
                        log.info(" ".join(f"{k}={v}" for k, v in counts.items()))
                    HEARTBEAT.touch()
                    stop.wait(interval)
        except psycopg.Error as exc:
            log.error("lifecycle_error type=%s", type(exc).__name__)
            stop.wait(1)


def main(arguments: list[str]) -> None:
    logging.basicConfig(level="INFO", format="%(asctime)s %(name)s %(levelname)s %(message)s")
    match arguments:
        case ["run"]:
            run(stop_on_signal())
        case ["export"]:
            with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
                export_ledger(conn, sys.stdout)
        case ["replay", path]:
            with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn, \
                    (nullcontext(sys.stdin) if path == "-" else open(path)) as source:
                log.info("replayed=%d", replay_ledger(conn, source, Quarantine()))
        case _:
            raise SystemExit("usage: python -m services.workers.lifecycle run|export|replay FILE (- reads standard input)")


if __name__ == "__main__":
    main(sys.argv[1:])
