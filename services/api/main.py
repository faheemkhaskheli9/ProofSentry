import logging
import os

import psycopg
from fastapi import FastAPI
from pydantic import BaseModel

from services.api import http
from services.api.assessments import router as assessments_router
from services.api.deletions import router as deletions_router
from services.api.resources import router as resources_router
from services.api.sessions import router as sessions_router

logging.basicConfig(level="INFO", format="%(asctime)s %(name)s %(levelname)s %(message)s")
app = FastAPI(title="ProofSentry", version="0.1.0")
http.install(app)
for router in (sessions_router, assessments_router, deletions_router, resources_router):
    app.include_router(router)


class Health(BaseModel):
    status: str


@app.get("/healthz", response_model=Health)
def health() -> Health:
    """Process liveness only. This endpoint accepts no submissions."""
    return Health(status="ok")


@app.get("/readyz", response_model=Health)
def ready() -> Health:
    """Ready once the database answers and holds the current schema."""
    with psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=3) as conn:
        conn.execute("SELECT root_id FROM assessments LIMIT 0")
    return Health(status="ok")
