"""Job claims, completion and the single decision that ends an assessment.

Locks are always taken in the order assessment, then job. Every write from a worker requires the
lease token and generation it was given, so a slow, canceled or replaced worker changes nothing.
"""

from dataclasses import dataclass
from uuid import UUID

import psycopg
from psycopg.types.json import Jsonb
from psycopg.types.range import Range

from packages.detectors.types import Check, Finding, Output
from packages.policy import engine

LEASE_SECONDS = 15
MAX_ATTEMPTS = 3
CORRECTION_WINDOW = "1 hour"
ACTIVE = ("queued", "running")
_STATE_RANK = {"failed": 0, "unavailable": 1, "unsupported": 2, "skipped": 3, "completed": 4}
# What each kind of evidence still owes when a job never finishes.
EXPECTED = {"text": ("text_patterns",), "url": ("url_structure", "url_reputation"),
            "image": ("ocr", "qr", "text_patterns")}


@dataclass(frozen=True)
class Claim:
    job_id: UUID
    assessment_id: UUID
    generation: int
    detector_key: str
    token: UUID
    input_type: str
    seconds_left: float


def _lock(conn: psycopg.Connection, job_id: UUID) -> UUID | None:
    """Lock the job's assessment and report whether it still exists."""
    row = conn.execute("SELECT a.id FROM assessments a JOIN jobs j ON j.assessment_id = a.id "
                       "WHERE j.id = %s FOR UPDATE OF a", (job_id,)).fetchone()
    return row and row[0]


def claim(conn: psycopg.Connection, job_id: UUID) -> Claim | None:
    with conn.transaction():
        if _lock(conn, job_id) is None:
            return None
        row = conn.execute(
            "UPDATE jobs j SET state='running', attempts=attempts+1, lease_token=gen_random_uuid(), "
            "lease_until=clock_timestamp() + make_interval(secs => %s) FROM assessments a "
            "WHERE j.id=%s AND a.id=j.assessment_id AND a.generation=j.generation AND a.status IN ('queued','running') "
            "AND a.expires_at > clock_timestamp() AND j.deadline_at > clock_timestamp() AND j.attempts < %s "
            "AND (j.state='queued' OR (j.state='running' AND j.lease_until < clock_timestamp())) "
            "RETURNING j.assessment_id, j.generation, j.detector_key, j.lease_token, a.input_type, "
            "extract(epoch FROM j.deadline_at - clock_timestamp())::float8",
            (LEASE_SECONDS, job_id, MAX_ATTEMPTS)).fetchone()
        if row is None:
            return None
        conn.execute("UPDATE assessments SET status='running' WHERE id=%s AND status='queued'", (row[0],))
        return Claim(job_id, *row)


def _held(conn: psycopg.Connection, held: Claim) -> bool:
    """Lock and confirm that this worker still owns the job."""
    if _lock(conn, held.job_id) is None:
        return False
    return conn.execute(
        "SELECT 1 FROM jobs j JOIN assessments a ON a.id=j.assessment_id WHERE j.id=%s AND j.state='running' "
        "AND j.lease_token=%s AND a.generation=%s AND a.status='running' FOR UPDATE OF j",
        (held.job_id, held.token, held.generation)).fetchone() is not None


def merge_checks(checks: list[Check]) -> list[Check]:
    """One row per check; the least complete result wins."""
    merged: dict[str, Check] = {}
    for check in checks:
        known = merged.get(check.key)
        if known is None or _STATE_RANK[check.state] < _STATE_RANK[known.state] or (
                check.state == known.state and check.reason and not known.reason):
            merged[check.key] = check
    return list(merged.values())


def _save_checks(conn: psycopg.Connection, assessment_id: UUID, checks: list[Check]) -> None:
    for c in merge_checks(checks):
        conn.execute("INSERT INTO check_results (assessment_id, check_key, state, mandatory, reason, detector_version) "
                     "VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                     (assessment_id, c.key, c.state, c.mandatory, c.reason, c.detector_version))


def complete(conn: psycopg.Connection, held: Claim, output: Output) -> bool:
    """Record analysis and publish the result, or do nothing if the lease was lost."""
    with conn.transaction():
        if not _held(conn, held):
            return False
        conn.execute("UPDATE jobs SET state='succeeded', lease_token=NULL, lease_until=NULL WHERE id=%s",
                     (held.job_id,))
        conn.execute("UPDATE assessments SET language=%s WHERE id=%s", (output.language, held.assessment_id))
        _save_checks(conn, held.assessment_id, output.checks)
        _finalize(conn, held.assessment_id, output.findings)
        return True


def complete_extraction(conn: psycopg.Connection, held: Claim, text: str, qr: tuple[str, ...],
                        checks: tuple[Check, ...]) -> str | None:
    """Hand extracted content to the text pool. Returns the object key that may now be removed."""
    with conn.transaction():
        if not _held(conn, held):
            return None
        conn.execute("UPDATE jobs SET state='succeeded', lease_token=NULL, lease_until=NULL WHERE id=%s",
                     (held.job_id,))
        conn.execute(
            "INSERT INTO extracted_content (assessment_id, text, qr, expires_at) "
            "SELECT id, %s, %s, LEAST(expires_at, now() + %s::interval) FROM assessments WHERE id=%s "
            "ON CONFLICT (assessment_id) DO NOTHING",
            (text.replace("\0", ""), Jsonb([code.replace("\0", "") for code in qr]), CORRECTION_WINDOW, held.assessment_id))
        _save_checks(conn, held.assessment_id, list(checks))
        child, = conn.execute(
            "INSERT INTO jobs (id, assessment_id, generation, detector_key, deadline_at) "
            "SELECT gen_random_uuid(), id, generation, 'text', deadline_at FROM assessments WHERE id=%s RETURNING id",
            (held.assessment_id,)).fetchone()
        conn.execute("INSERT INTO job_outbox (job_id) VALUES (%s)", (child,))
        row = conn.execute("DELETE FROM assessment_inputs WHERE assessment_id=%s RETURNING object_key",
                           (held.assessment_id,)).fetchone()
        return row and row[0]


def fail(conn: psycopg.Connection, held: Claim, code: str, *, transient: bool) -> None:
    """Retry a transient fault with backoff, or end the assessment with an honest gap."""
    with conn.transaction():
        if not _held(conn, held):
            return
        attempts, = conn.execute("SELECT attempts FROM jobs WHERE id=%s", (held.job_id,)).fetchone()
        if transient and attempts < MAX_ATTEMPTS:
            conn.execute("UPDATE jobs SET state='queued', error_code=%s, lease_token=NULL, lease_until=NULL "
                         "WHERE id=%s", (code, held.job_id))
            conn.execute("UPDATE job_outbox SET published_at=NULL, available_at=clock_timestamp() + "
                         "make_interval(secs => %s) WHERE job_id=%s", (0.5 * 2 ** attempts, held.job_id))
            return
        conn.execute("UPDATE jobs SET state='failed', error_code=%s, lease_token=NULL, lease_until=NULL WHERE id=%s",
                     (code, held.job_id))
        _finalize(conn, held.assessment_id, [], missing="processing_failed")


def _finalize(conn: psycopg.Connection, assessment_id: UUID, findings: list[Finding], missing: str = "timeout") -> None:
    """Apply policy once. The caller holds the assessment lock and has checked it is active."""
    input_type, = conn.execute("SELECT input_type FROM assessments WHERE id=%s", (assessment_id,)).fetchone()
    present = {row[0] for row in conn.execute("SELECT check_key FROM check_results WHERE assessment_id=%s",
                                              (assessment_id,))}
    produced = bool(present)
    _save_checks(conn, assessment_id, [Check(key, "failed", engine.VERSION, missing)
                                       for key in EXPECTED[input_type] if key not in present])
    checks = [Check(k, s, v, r, m) for k, s, v, r, m in conn.execute(
        "SELECT check_key, state, detector_version, reason, mandatory FROM check_results WHERE assessment_id=%s",
        (assessment_id,))]
    decision = engine.decide(findings, checks)
    for position, f in enumerate(decision.findings):
        conn.execute(
            "INSERT INTO findings (assessment_id, position, code, severity, evidence_kind, redacted_excerpt, span, "
            "source_ref, detector_version, limitations) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (assessment_id, position, f.code, f.severity, f.evidence_kind, f.excerpt.replace("\0", ""),
             Range(*f.span) if f.span else None, f.source_ref, f.detector_version, f.limitations))
    for position, action in enumerate(decision.actions):
        conn.execute("INSERT INTO assessment_actions VALUES (%s,%s,%s)", (assessment_id, position, action))
    whole = all(c.state == "completed" for c in checks if c.mandatory)
    status = "completed" if whole else "partial" if produced else "failed"
    conn.execute(
        "UPDATE assessments SET status=%s, concern=%s, policy_version=%s, generated_at=clock_timestamp() "
        "WHERE id=%s AND status IN ('queued','running')",
        (status, None if status == "failed" else decision.concern, decision.version, assessment_id))
    discard_input(conn, assessment_id)


def discard_input(conn: psycopg.Connection, assessment_id: UUID) -> None:
    """Drop text now. A file keeps its row, already expired, until the lifecycle worker removes both."""
    conn.execute("DELETE FROM assessment_inputs WHERE assessment_id=%s AND object_key IS NULL", (assessment_id,))
    conn.execute("UPDATE assessment_inputs SET expires_at=clock_timestamp() WHERE assessment_id=%s", (assessment_id,))


def expire_overdue(conn: psycopg.Connection, limit: int = 50) -> int:
    """End assessments past the hard deadline, whatever their jobs are doing."""
    with conn.transaction():
        due = [row[0] for row in conn.execute(
            "SELECT id FROM assessments WHERE status IN ('queued','running') AND deadline_at <= clock_timestamp() "
            "ORDER BY deadline_at LIMIT %s FOR UPDATE SKIP LOCKED", (limit,))]
        for assessment_id in due:
            conn.execute("UPDATE jobs SET state='failed', error_code='deadline', lease_token=NULL, lease_until=NULL "
                         "WHERE assessment_id=%s AND state IN ('queued','running')", (assessment_id,))
            _finalize(conn, assessment_id, [])
        return len(due)


def recover_leases(conn: psycopg.Connection, limit: int = 50) -> int:
    """Re-announce work whose worker died, and work the queue may have lost."""
    with conn.transaction():
        return conn.execute(
            "UPDATE job_outbox SET published_at=NULL WHERE job_id IN ("
            "SELECT o.job_id FROM job_outbox o JOIN jobs j ON j.id=o.job_id "
            "WHERE j.state IN ('queued','running') AND j.deadline_at > clock_timestamp() "
            "AND o.published_at < clock_timestamp() - interval '5 seconds' "
            "AND (j.state='queued' OR j.lease_until < clock_timestamp()) "
            "LIMIT %s FOR UPDATE OF o SKIP LOCKED)", (limit,)).rowcount
