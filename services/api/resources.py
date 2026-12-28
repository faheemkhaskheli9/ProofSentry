"""Reviewed reporting contacts plus general recovery steps."""

from datetime import UTC, date, datetime
from typing import Annotated

from fastapi import APIRouter, Query, Response
from pydantic import BaseModel

from packages.policy import guidance

router = APIRouter(prefix="/v1/resources")


class Contact(BaseModel):
    id: str
    type: str
    name: str
    url: str
    reviewed_on: date


class RecoveryGuide(BaseModel):
    id: str
    title: str
    steps: list[str]


class Resources(BaseModel):
    country: str | None
    locale: str
    version: str
    generic_fallback: bool
    contacts: list[Contact]
    recovery: list[RecoveryGuide]


@router.get("")
def support_resources(
    response: Response,
    country: Annotated[str | None, Query(pattern=r"^[A-Z]{2}$")] = None,
    locale: Annotated[str, Query(max_length=35)] = "en",
) -> Resources:
    contacts = guidance.resources(country, datetime.now(UTC).date()) if country else []
    response.headers["Cache-Control"] = "public, max-age=300"
    return Resources(country=country, locale=guidance.pick(locale), version=guidance.VERSION,
                     generic_fallback=not contacts, contacts=contacts, recovery=guidance.recovery(locale))
