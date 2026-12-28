"""Decode, OCR and scan an image outside the worker process."""

import json
import os
import signal
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from packages.detectors.types import Check
from packages.media.validation import Media

VERSION = "media-1"
TIMEOUT = 12.0
LOW_CONFIDENCE = 55.0
_CHILD = Path(__file__).with_name("extract.py")


class ExtractionTimeout(Exception):
    pass


class ExtractionFailed(Exception):
    pass


@dataclass(frozen=True)
class Extracted:
    text: str
    qr: tuple[str, ...]
    checks: tuple[Check, ...]


def _run(media: Media, timeout: float) -> dict:
    process = subprocess.Popen(
        [sys.executable, "-I", str(_CHILD), media.format],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True, cwd="/",
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "OMP_THREAD_LIMIT": "1", "LANG": "C.UTF-8",
             **({"TESSDATA_PREFIX": os.environ["TESSDATA_PREFIX"]} if "TESSDATA_PREFIX" in os.environ else {})})
    try:
        output, _ = process.communicate(media.data, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ExtractionTimeout from None
    finally:
        # The OCR program shares the child's process group.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
    if process.returncode:
        raise ExtractionFailed
    try:
        return json.loads(output)
    except ValueError:
        raise ExtractionFailed from None


def extract(media: Media, timeout: float = TIMEOUT) -> Extracted:
    raw = _run(media, timeout)
    text, codes = raw["text"].strip(), tuple(raw["qr"])
    if not text:
        ocr = Check("ocr", "completed", VERSION, "no_text_found")
    elif raw["confidence"] < LOW_CONFIDENCE:
        ocr = Check("ocr", "failed", VERSION, "low_quality")
    else:
        ocr = Check("ocr", "completed", VERSION)
    return Extracted(text, codes, (
        ocr,
        Check("qr", "completed", VERSION, None if codes else "none_found"),
        # Signatures are not validated yet, and their absence says nothing about authenticity.
        Check("provenance", "unsupported", VERSION, "validation_unsupported", False) if media.credentials
        else Check("provenance", "completed", VERSION, "metadata_absent", False),
    ))
