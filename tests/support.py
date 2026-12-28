"""Shared helpers. Every message, name, address and picture here is invented."""

import io
import os
import shutil
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

import psycopg
import zxingcpp
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageFont

from packages.media.quarantine import Quarantine
from services.api.main import app
from services.db.migrate import migrate
from services.workers import runner

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
SCAM = "Your bank account will be blocked today. Send the OTP code now or lose your money."


def picture(text=SCAM, qr=None, fmt="PNG", size=(1500, 700)) -> bytes:
    image = Image.new("RGB", size, "white")
    font = ImageFont.truetype(FONT, 30) if os.path.exists(FONT) else ImageFont.load_default(30)
    ImageDraw.Draw(image).text((40, 40), text, fill="black", font=font)
    if qr:
        code = zxingcpp.create_barcode(qr, zxingcpp.BarcodeFormat.QRCode).to_image(scale=6)
        image.paste(Image.fromarray(code), (100, 250))
    out = io.BytesIO()
    image.save(out, fmt)
    return out.getvalue()


@unittest.skipUnless(os.environ.get("TEST_DATABASE_URL"), "requires a disposable PostgreSQL database")
class DatabaseTest(unittest.TestCase):
    def setUp(self):
        self.dsn = os.environ["TEST_DATABASE_URL"]
        self.folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        self.enterContext(patch.dict(os.environ, DATABASE_URL=self.dsn, ENABLE_ASSESSMENT_INTAKE="1",
                                     QUARANTINE_DIR=self.folder))
        migrate(self.dsn)
        self.conn = psycopg.connect(self.dsn, autocommit=True)
        self.addCleanup(self.conn.close)
        self.conn.execute("TRUNCATE guest_principals, deletion_ledger, audit_events CASCADE")
        self.quarantine = Quarantine()
        self.client = self.enterContext(TestClient(app, base_url="https://testserver", raise_server_exceptions=False))
        self.client.post("/v1/session").raise_for_status()

    def key(self):
        return {"Idempotency-Key": uuid4().hex}

    def submit(self, text=SCAM, **changes):
        body = {"kind": "text", "text": text, "processing_consent": True} | changes
        response = self.client.post("/v1/assessments", headers=self.key(), json=body)
        self.assertEqual(response.status_code, 202, response.text)
        return response.json()["assessment_id"]

    def upload(self, data=None, key=None, **fields):
        return self.client.post("/v1/assessments", headers=key or self.key(),
                                data={"processing_consent": "true"} | fields,
                                files={"image": ("holiday-with-names.png", data or picture(), "image/png")})

    def work(self):
        """Run every queued job, including jobs created on the way."""
        outcomes = []
        while rows := self.conn.execute("SELECT id FROM jobs WHERE state='queued'").fetchall():
            outcomes += [runner.process(self.conn, job, self.quarantine) for job, in rows]
        return outcomes

    def result(self, assessment_id, **params):
        response = self.client.get(f"/v1/assessments/{assessment_id}", params=params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def scalar(self, query, *args):
        return self.conn.execute(query, args).fetchone()[0]
