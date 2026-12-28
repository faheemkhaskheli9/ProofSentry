"""Owner-scoped deletion status. It reveals nothing about what was deleted."""

import os
from datetime import datetime
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel

from services.api.http import NO_STORE
from services.api.sessions import require_guest

router = APIRouter(prefix="/v1/deletions")


class Deletion(BaseModel):
    deletion_id: UUID
    state: str
    requested_at: datetime
    completed_at: datetime | None


@router.get("/{deletion_id}")
def deletion_status(deletion_id: UUID, response: Response,
                    principal: tuple[UUID, datetime] = Depends(require_guest)) -> Deletion:
    with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
        row = conn.execute("SELECT id, state, requested_at, completed_at FROM deletion_ledger "
                           "WHERE id=%s AND owner_id=%s", (deletion_id, principal[0])).fetchone()
    if row is None:
        raise HTTPException(404, "Deletion not found", headers=NO_STORE)
    response.headers.update(NO_STORE)
    return Deletion(deletion_id=row[0], state=row[1], requested_at=row[2], completed_at=row[3])
