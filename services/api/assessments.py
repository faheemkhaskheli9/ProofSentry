"""Private assessments: intake, results, correction, cancellation, deletion and feedback.

Rows are always locked in the order guest, assessment, job.
"""

import hashlib
import hmac
import os
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, ValidationError
from psycopg.types.json import Jsonb

from packages.contracts.intake import (Correction, ImageSubmission, Submission, TextSubmission, URLSubmission,
                                       intake_adapter)
from packages.media.quarantine import Quarantine
from packages.media.validation import MAX_BYTES, MediaError, inspect
from packages.policy import guidance
from services.api.http import JSON_LIMIT, MULTIPART_LIMIT, NO_STORE, PrivateRoute
from services.api.sessions import COOKIE, digest, lookup, require_guest
from services.workers.jobs import discard_input

GUEST_QUOTA = 10
MAX_FEEDBACK_CHANGES = 5
CONSENT_VERSION = "privacy-1"
TERMINAL = ("completed", "partial", "failed")

router = APIRouter(prefix="/v1/assessments", route_class=PrivateRoute)
Guest = Annotated[tuple[UUID, datetime], Depends(require_guest)]
Key = Annotated[str, Header(alias="Idempotency-Key", min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")]


class Receipt(BaseModel):
    assessment_id: UUID
    status: str
    poll_after_seconds: int = 1


class FindingView(BaseModel):
    code: str
    title: str
    severity: str
    evidence_kind: str
    redacted_excerpt: str
    span: tuple[int, int] | None
    source_ref: str
    observed_at: datetime
    detector_version: str
    limitations: str


class CheckView(BaseModel):
    code: str
    label: str
    state: str
    reason: str | None
    explanation: str | None
    mandatory: bool
    detector_version: str
    observed_at: datetime


class Action(BaseModel):
    code: str
    label: str


class Assessment(Receipt):
    input_type: str
    parent_id: UUID | None
    language: str | None
    concern: str | None
    concern_label: str | None
    concern_note: str | None
    findings: list[FindingView]
    checks: list[CheckView]
    recommended_actions: list[Action]
    policy_version: str | None
    guidance_version: str
    guidance_review: str
    generated_at: datetime | None
    expires_at: datetime
    extracted_text: str | None
    qr_codes: list[str]
    correctable_until: datetime | None


class DeletionReceipt(BaseModel):
    deletion_id: UUID
    state: str


class Feedback(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    rating: Literal["helpful", "unclear", "false_alarm", "missed_risk"]
    # Separate from processing consent, off unless chosen, and withdrawable by sending false.
    evidence_reuse: bool = False


class FeedbackReceipt(BaseModel):
    rating: str
    evidence_reuse: bool


def _connect() -> psycopg.Connection:
    return psycopg.connect(os.environ["DATABASE_URL"])


def _not_found() -> HTTPException:
    # Someone else's assessment and a missing one must look the same.
    return HTTPException(404, "Assessment not found", headers=NO_STORE)


def _lock_guest(conn: psycopg.Connection, credential: bytes | None) -> tuple[UUID, datetime, int]:
    """Serialize quota, replay and deletion decisions for one guest."""
    row = credential and conn.execute(
        "SELECT id, expires_at, submissions FROM guest_principals "
        "WHERE token_digest=%s AND expires_at > clock_timestamp() FOR UPDATE", (credential,)).fetchone()
    if not row:
        raise HTTPException(401, "Guest session required", headers=NO_STORE)
    return row


def _fingerprint(request: Request, *parts: bytes) -> bytes:
    """Bind a replay to its content without storing anything that could confirm a guess later."""
    return hmac.digest(request.cookies[COOKIE].encode("ascii"), b"".join(parts), "sha256")


def _replay(conn: psycopg.Connection, owner_id: UUID, key: str, fingerprint: bytes) -> Receipt | None:
    prior = conn.execute(
        "SELECT id, status, request_digest FROM assessments WHERE owner_id=%s AND idempotency_key=%s",
        (owner_id, key)).fetchone()
    if prior is None:
        return None
    if prior[2] != fingerprint:
        raise HTTPException(409, "Key already used for a different submission", headers=NO_STORE)
    if prior[1] == "deleting":
        raise HTTPException(409, "That submission was deleted", headers=NO_STORE)
    return Receipt(assessment_id=prior[0], status=prior[1])


def _admit(conn: psycopg.Connection, owner: tuple[UUID, datetime, int]) -> None:
    if owner[2] >= GUEST_QUOTA:
        raise HTTPException(429, "Guest session quota reached", headers=NO_STORE)
    waiting, = conn.execute("SELECT count(*) FROM jobs WHERE state IN ('queued','running') "
                            "AND deadline_at > clock_timestamp()").fetchone()
    if waiting >= int(os.environ.get("MAX_QUEUE_DEPTH", "200")):
        # Refusing now is kinder than accepting work that would miss its deadline.
        raise HTTPException(503, "Too many checks in progress", headers=NO_STORE | {"Retry-After": "15"})


def _insert(conn: psycopg.Connection, owner_id: UUID, key: str, fingerprint: bytes, submission: Submission,
            input_type: str, job: str, parent: tuple[UUID, UUID] | None = None) -> UUID:
    assessment_id, job_id = uuid4(), uuid4()
    conn.execute(
        "INSERT INTO assessments (id, owner_id, idempotency_key, request_digest, root_id, parent_id, input_type, "
        "country, locale, expires_at) SELECT %s, id, %s, %s, %s, %s, %s, %s, %s, "
        "LEAST(expires_at, now() + interval '24 hours') FROM guest_principals WHERE id=%s",
        (assessment_id, key, fingerprint, parent[1] if parent else assessment_id, parent and parent[0], input_type,
         submission.country, submission.locale, owner_id))
    conn.execute("INSERT INTO consent_events (assessment_id, purpose, granted, policy_version) "
                 "VALUES (%s,'processing',true,%s)", (assessment_id, CONSENT_VERSION))
    conn.execute("INSERT INTO jobs (id, assessment_id, detector_key) VALUES (%s,%s,%s)", (job_id, assessment_id, job))
    conn.execute("INSERT INTO job_outbox (job_id) VALUES (%s)", (job_id,))
    conn.execute("UPDATE guest_principals SET submissions=submissions+1 WHERE id=%s", (owner_id,))
    return assessment_id


def _create(credential: bytes, key: str, fingerprint: bytes, submission: Submission, image: bytes | None) -> Receipt:
    quarantine = Quarantine() if image else None
    object_key = None
    try:
        with _connect() as conn:
            owner = _lock_guest(conn, credential)
            if prior := _replay(conn, owner[0], key, fingerprint):
                return prior
            _admit(conn, owner)
            if quarantine:
                kind, content, object_key = "image", None, quarantine.put(image)
            else:
                kind, content = submission.kind, submission.model_dump_json().encode()
            assessment_id = _insert(conn, owner[0], key, fingerprint, submission, kind, kind)
            conn.execute("INSERT INTO assessment_inputs (assessment_id, content, object_key) VALUES (%s,%s,%s)",
                         (assessment_id, content, object_key))
        return Receipt(assessment_id=assessment_id, status="queued")
    except BaseException:
        if object_key:
            quarantine.remove(object_key)
        raise


def _invalid() -> HTTPException:
    return HTTPException(422, "Invalid submission or idempotency key", headers=NO_STORE)


async def _read_picture(request: Request) -> tuple[ImageSubmission, bytes]:
    async with request.form(max_files=1, max_fields=3, max_part_size=1024) as form:
        fields = dict(form.multi_items())
        upload = fields.pop("image", None)
        if len(fields) + (upload is not None) != len(form.multi_items()) or not hasattr(upload, "read"):
            raise _invalid()
        if "processing_consent" in fields:
            fields["processing_consent"] = fields["processing_consent"] == "true"
        try:
            submission = ImageSubmission.model_validate(fields)
        except ValidationError:
            raise _invalid() from None
        # The file name and declared type are ignored: only the bytes decide.
        data = await upload.read(MAX_BYTES + 1)
    try:
        return submission, inspect(data).data
    except MediaError as exc:
        status, detail = {
            "too_large": (413, "Picture too large"),
            "unsupported_type": (415, "Only single-frame PNG, JPEG and WebP pictures are supported"),
        }.get(exc.code, (422, "The picture is damaged or not a plain picture"))
        raise HTTPException(status, detail, headers=NO_STORE) from None


_INTAKE_DOCS = {
    "x-accepts": {"application/json": JSON_LIMIT, "multipart/form-data": MULTIPART_LIMIT},
    "requestBody": {"required": True, "content": {
        "application/json": {"schema": {"oneOf": [TextSubmission.model_json_schema(),
                                                  URLSubmission.model_json_schema()]}},
        "multipart/form-data": {"schema": {
            "type": "object", "required": ["image", "processing_consent"], "additionalProperties": False,
            "properties": {
                "image": {"type": "string", "format": "binary", "description": "PNG, JPEG or WebP, 10 MiB, 20 MP"},
                "processing_consent": {"const": "true"}, "locale": {"type": "string"},
                "country": {"type": "string"}}}}}}}


@router.post("", status_code=202, openapi_extra=_INTAKE_DOCS)
async def create_assessment(request: Request, response: Response, idempotency_key: Key) -> Receipt:
    """Accept text, one link or one picture for analysis. Links are never opened."""
    credential = digest(request)

    def signed_in() -> bool:
        with _connect() as conn:
            return lookup(conn, credential) is not None

    # Refuse strangers before reading up to 10 MiB from them.
    if credential is None or not await run_in_threadpool(signed_in):
        raise HTTPException(401, "Guest session required", headers=NO_STORE)
    if request.headers["content-type"].split(";")[0].strip().lower() == "multipart/form-data":
        submission, image = await _read_picture(request)
        parts = (submission.model_dump_json().encode(), hashlib.sha256(image).digest())
    else:
        try:
            submission, image = intake_adapter.validate_json(await request.body()), None
        except ValidationError as exc:
            raise RequestValidationError(exc.errors(include_url=False, include_input=False)) from None
        parts = (submission.model_dump_json().encode(),)
    response.headers.update(NO_STORE)
    return await run_in_threadpool(_create, credential, idempotency_key, _fingerprint(request, *parts),
                                   submission, image)


@router.get("/{assessment_id}")
def read_assessment(assessment_id: UUID, response: Response, principal: Guest,
                    locale: Annotated[str | None, Query(max_length=35)] = None) -> Assessment:
    """Return status, evidence, coverage and advice. The locale only changes wording."""
    with _connect() as conn:
        conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
        row = conn.execute(
            "SELECT status, input_type, parent_id, language, concern, policy_version, generated_at, expires_at, locale "
            "FROM assessments WHERE owner_id=%s AND id=%s AND status NOT IN ('deleting','deleted') "
            "AND expires_at > clock_timestamp()", (principal[0], assessment_id)).fetchone()
        if row is None:
            raise _not_found()
        findings = conn.execute(
            "SELECT code, severity, evidence_kind, redacted_excerpt, lower(span), upper(span), source_ref, observed_at, "
            "detector_version, limitations FROM findings WHERE assessment_id=%s ORDER BY position",
            (assessment_id,)).fetchall()
        checks = conn.execute(
            "SELECT check_key, state, reason, mandatory, detector_version, observed_at FROM check_results "
            "WHERE assessment_id=%s ORDER BY mandatory DESC, check_key", (assessment_id,)).fetchall()
        actions = conn.execute("SELECT action_code FROM assessment_actions WHERE assessment_id=%s ORDER BY position",
                               (assessment_id,)).fetchall()
        extracted = conn.execute("SELECT text, qr, expires_at FROM extracted_content WHERE assessment_id=%s "
                                 "AND expires_at > clock_timestamp()", (assessment_id,)).fetchone()
    status, input_type, parent_id, language, concern, policy_version, generated_at, expires_at, stored = row
    tag = guidance.pick(locale or stored)
    response.headers.update(NO_STORE)
    done = status in TERMINAL
    return Assessment(
        assessment_id=assessment_id, status=status, input_type=input_type, parent_id=parent_id, language=language,
        concern=concern, concern_label=concern and guidance.label("concerns", concern, tag),
        concern_note=concern and guidance.label("concern_notes", concern, tag),
        findings=[FindingView(
            code=f[0], title=guidance.label("findings", f[0], tag), severity=f[1], evidence_kind=f[2],
            redacted_excerpt=f[3], span=None if f[4] is None else (f[4], f[5]), source_ref=f[6], observed_at=f[7],
            detector_version=f[8], limitations=f[9]) for f in findings],
        checks=[CheckView(
            code=c[0], label=guidance.label("checks", c[0], tag), state=c[1], reason=c[2],
            explanation=c[2] and guidance.label("check_reasons", c[2], tag), mandatory=c[3], detector_version=c[4],
            observed_at=c[5]) for c in checks] if done else [],
        recommended_actions=[Action(code=a, label=guidance.label("actions", a, tag)) for a, in actions],
        policy_version=policy_version, guidance_version=guidance.VERSION,
        guidance_review=guidance.DATA["review"][tag], generated_at=generated_at, expires_at=expires_at,
        extracted_text=extracted[0] if extracted and done else None,
        qr_codes=extracted[1] if extracted and done else [],
        correctable_until=extracted[2] if extracted and done else None)


@router.post("/{assessment_id}/corrections", status_code=202)
def correct_text(assessment_id: UUID, request: Request, response: Response, correction: Correction,
                 idempotency_key: Key) -> Receipt:
    """Analyze corrected picture text as a new linked revision. The first result is unchanged."""
    credential = digest(request)
    with _connect() as conn:
        owner = _lock_guest(conn, credential)
        fingerprint = _fingerprint(request, assessment_id.bytes, correction.model_dump_json().encode())
        response.headers.update(NO_STORE)
        if prior := _replay(conn, owner[0], idempotency_key, fingerprint):
            return prior
        parent = conn.execute(
            "SELECT a.root_id, e.qr FROM assessments a LEFT JOIN extracted_content e ON e.assessment_id=a.id "
            "AND e.expires_at > clock_timestamp() WHERE a.owner_id=%s AND a.id=%s "
            "AND a.status NOT IN ('deleting','deleted') AND a.expires_at > clock_timestamp()",
            (owner[0], assessment_id)).fetchone()
        if parent is None:
            raise _not_found()
        done, = conn.execute("SELECT status = ANY(%s) FROM assessments WHERE id=%s FOR UPDATE",
                             (list(TERMINAL), assessment_id)).fetchone()
        if parent[1] is None or not done:
            raise HTTPException(409, "No recognized text is available to correct", headers=NO_STORE)
        _admit(conn, owner)
        revision = _insert(conn, owner[0], idempotency_key, fingerprint, correction, "image", "text",
                           (assessment_id, parent[0]))
        conn.execute(
            "INSERT INTO extracted_content (assessment_id, text, qr, expires_at) SELECT %s, %s, %s, "
            "LEAST(expires_at, now() + interval '1 hour') FROM assessments WHERE id=%s",
            (revision, correction.text.replace("\0", ""), Jsonb(parent[1]), revision))
        conn.execute(
            "INSERT INTO check_results (assessment_id, check_key, state, mandatory, reason, detector_version) "
            "SELECT %s, check_key, CASE check_key WHEN 'ocr' THEN 'completed' ELSE state END, mandatory, "
            "CASE check_key WHEN 'ocr' THEN 'corrected_by_user' ELSE reason END, detector_version FROM check_results "
            "WHERE assessment_id=%s AND check_key IN ('ocr','qr','provenance')", (revision, assessment_id))
    return Receipt(assessment_id=revision, status="queued")


@router.post("/{assessment_id}/cancel")
def cancel_assessment(assessment_id: UUID, response: Response, principal: Guest) -> Receipt:
    """Stop unfinished work. Repeating it, or canceling finished work, changes nothing."""
    with _connect() as conn:
        row = conn.execute("SELECT status FROM assessments WHERE owner_id=%s AND id=%s "
                           "AND status NOT IN ('deleting','deleted') FOR UPDATE",
                           (principal[0], assessment_id)).fetchone()
        if row is None:
            raise _not_found()
        status, = row
        if status in {"queued", "running"}:
            status = "canceled"
            conn.execute("UPDATE assessments SET status='canceled', generation=generation+1 WHERE id=%s",
                         (assessment_id,))
            conn.execute("UPDATE jobs SET state='canceled', lease_token=NULL, lease_until=NULL "
                         "WHERE assessment_id=%s AND state IN ('queued','running')", (assessment_id,))
            conn.execute("DELETE FROM extracted_content WHERE assessment_id=%s", (assessment_id,))
            discard_input(conn, assessment_id)
    response.headers.update(NO_STORE)
    return Receipt(assessment_id=assessment_id, status=status)


@router.delete("/{assessment_id}", status_code=202)
def delete_assessment(assessment_id: UUID, request: Request, response: Response) -> DeletionReceipt:
    """Hide this assessment and all its revisions at once, then remove them in the background."""
    credential = digest(request)
    with _connect() as conn:
        owner_id = _lock_guest(conn, credential)[0]
        response.headers.update(NO_STORE)
        prior = conn.execute("SELECT id, state FROM deletion_ledger WHERE owner_id=%s AND %s = ANY(subject_ids)",
                             (owner_id, assessment_id)).fetchone()
        if prior:
            return DeletionReceipt(deletion_id=prior[0], state=prior[1])
        rows = conn.execute(
            "SELECT id, root_id FROM assessments WHERE root_id = (SELECT root_id FROM assessments "
            "WHERE owner_id=%s AND id=%s) ORDER BY id FOR UPDATE", (owner_id, assessment_id)).fetchall()
        if not rows:
            raise _not_found()
        subjects = [row[0] for row in rows]
        conn.execute("UPDATE assessments SET status='deleting', generation=generation+1, deleted_at=clock_timestamp() "
                     "WHERE id = ANY(%s)", (subjects,))
        conn.execute("UPDATE jobs SET state='canceled', lease_token=NULL, lease_until=NULL "
                     "WHERE assessment_id = ANY(%s) AND state IN ('queued','running')", (subjects,))
        deletion_id, state = conn.execute(
            "INSERT INTO deletion_ledger (root_id, owner_id, subject_ids) VALUES (%s,%s,%s) RETURNING id, state",
            (rows[0][1], owner_id, subjects)).fetchone()
        conn.execute("INSERT INTO audit_events (event, subject_id) VALUES ('deletion_requested', %s)", (deletion_id,))
    return DeletionReceipt(deletion_id=deletion_id, state=state)


@router.post("/{assessment_id}/feedback")
def give_feedback(assessment_id: UUID, response: Response, feedback: Feedback, principal: Guest) -> FeedbackReceipt:
    """Record one opinion per assessment. It never changes the result and carries no free text."""
    with _connect() as conn:
        row = conn.execute("SELECT status FROM assessments WHERE owner_id=%s AND id=%s "
                           "AND status NOT IN ('deleting','deleted') AND expires_at > clock_timestamp() FOR UPDATE",
                           (principal[0], assessment_id)).fetchone()
        if row is None:
            raise _not_found()
        if row[0] not in TERMINAL:
            raise HTTPException(409, "The check has not finished", headers=NO_STORE)
        saved = conn.execute(
            "INSERT INTO feedback (assessment_id, rating) VALUES (%s,%s) ON CONFLICT (assessment_id) DO UPDATE "
            "SET rating=EXCLUDED.rating, revisions=feedback.revisions+1, updated_at=clock_timestamp() "
            "WHERE feedback.revisions < %s RETURNING revisions",
            (assessment_id, feedback.rating, MAX_FEEDBACK_CHANGES)).fetchone()
        reuse = conn.execute("SELECT granted FROM consent_events WHERE assessment_id=%s AND purpose='evidence_reuse' "
                             "ORDER BY id DESC LIMIT 1", (assessment_id,)).fetchone()
        current = bool(reuse and reuse[0])
        # Withdrawing permission always works, even after the limit on changes.
        if saved is None and not (current and not feedback.evidence_reuse):
            raise HTTPException(429, "Feedback changed too many times", headers=NO_STORE)
        if current != feedback.evidence_reuse:
            conn.execute("INSERT INTO consent_events (assessment_id, purpose, granted, policy_version) "
                         "VALUES (%s,'evidence_reuse',%s,%s)", (assessment_id, feedback.evidence_reuse, CONSENT_VERSION))
    response.headers.update(NO_STORE)
    return FeedbackReceipt(rating=feedback.rating, evidence_reuse=feedback.evidence_reuse)
