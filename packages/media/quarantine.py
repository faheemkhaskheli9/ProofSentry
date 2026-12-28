"""Private storage for uploads awaiting processing. Objects are never served to anyone.

Keys are random and carry no user data. A cloud adapter needs only these five methods.
"""

import os
import re
import secrets
import time
from collections.abc import Iterator
from pathlib import Path


class Quarantine:
    def __init__(self, root: str | None = None):
        self.root = Path(root or os.environ["QUARANTINE_DIR"])

    def _path(self, key: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{32}", key):
            raise ValueError("Invalid object key")
        return self.root / key

    def put(self, data: bytes) -> str:
        key = secrets.token_hex(16)
        fd = os.open(self._path(key), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        return key

    def get(self, key: str) -> bytes:
        return self._path(key).read_bytes()

    def remove(self, key: str) -> None:
        self._path(key).unlink(missing_ok=True)

    def older_than(self, seconds: float) -> Iterator[str]:
        cutoff = time.time() - seconds
        for path in self.root.iterdir():
            try:
                if re.fullmatch(r"[0-9a-f]{32}", path.name) and path.stat().st_mtime < cutoff:
                    yield path.name
            except FileNotFoundError:
                continue
