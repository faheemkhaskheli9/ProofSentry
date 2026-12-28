"""Check an image's own structure before any decoder sees it.

Declared type and filename are ignored. Anything ambiguous between formats is refused.
"""

import struct
from dataclasses import dataclass

MAX_BYTES = 10 * 1024 * 1024
MAX_PIXELS = 20_000_000


class MediaError(ValueError):
    """`code` is one of unsupported_type, malformed, too_large."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Media:
    format: str  # PNG, JPEG or WEBP
    width: int
    height: int
    credentials: bool  # C2PA data is present. Presence alone proves nothing.
    data: bytes  # with any trailer removed


def inspect(data: bytes) -> Media:
    if len(data) > MAX_BYTES:
        raise MediaError("too_large")
    try:
        if data.startswith(b"\x89PNG\r\n\x1a\n"):
            media = _png(data)
        elif data.startswith(b"\xff\xd8\xff"):
            media = _jpeg(data)
        elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            media = _webp(data)
        else:
            raise MediaError("unsupported_type")
    except (struct.error, IndexError):
        raise MediaError("malformed") from None
    # A PDF header may sit near the start, and a ZIP directory near the end, of another format.
    if b"%PDF-" in data[:1024] or _zip_directory(data):
        raise MediaError("malformed")
    if not media.width or not media.height:
        raise MediaError("malformed")
    if media.width * media.height > MAX_PIXELS:
        raise MediaError("too_large")
    return media


def _zip_directory(data: bytes) -> bool:
    start = max(0, len(data) - 65_557)
    at = data.find(b"PK\x05\x06", start)
    while at >= 0:
        if at + 22 <= len(data) and at + 22 + struct.unpack_from("<H", data, at + 20)[0] <= len(data):
            offset, = struct.unpack_from("<I", data, at + 16)
            if struct.unpack_from("<H", data, at + 10)[0] == 0 or offset < at:
                return True
        at = data.find(b"PK\x05\x06", at + 1)
    return False


def _png(data: bytes) -> Media:
    at, size, credentials = 8, (0, 0), False
    while True:
        length, kind = struct.unpack_from(">I4s", data, at)
        if at == 8:
            if kind != b"IHDR" or length != 13:
                raise MediaError("malformed")
            size = struct.unpack_from(">II", data, at + 8)
        if kind == b"acTL":
            raise MediaError("unsupported_type")
        credentials |= kind == b"caBX"
        at += 12 + length
        if at > len(data):
            raise MediaError("malformed")
        if kind == b"IEND":
            break
    if at != len(data):
        raise MediaError("malformed")
    return Media("PNG", *size, credentials, data)


def _jpeg(data: bytes) -> Media:
    at, size, credentials = 2, (0, 0), False
    while True:
        if data[at] != 0xFF:
            raise MediaError("malformed")
        while data[at] == 0xFF:
            at += 1
        marker = data[at]
        at += 1
        if marker == 0xD9:
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            continue
        length, = struct.unpack_from(">H", data, at)
        if length < 2 or at + length > len(data):
            raise MediaError("malformed")
        if 0xC0 <= marker <= 0xCF and marker not in {0xC4, 0xC8, 0xCC}:
            height, width = struct.unpack_from(">HH", data, at + 3)
            if size != (0, 0):
                raise MediaError("malformed")
            size = (width, height)
        credentials |= marker == 0xEB and b"c2pa" in data[at:at + length]
        at += length
        if marker == 0xDA:  # entropy-coded data runs to the next real marker
            while True:
                at = data.find(b"\xff", at)
                if at < 0:
                    raise MediaError("malformed")
                if data[at + 1] == 0 or 0xD0 <= data[at + 1] <= 0xD7:
                    at += 2
                else:
                    break
    # Phones often append private data after the image. It is dropped, not stored.
    return Media("JPEG", *size, credentials, data[:at])


def _webp(data: bytes) -> Media:
    if struct.unpack_from("<I", data, 4)[0] + 8 != len(data):
        raise MediaError("malformed")
    at, size, credentials = 12, (0, 0), False
    while at < len(data):
        kind, length = struct.unpack_from("<4sI", data, at)
        body = at + 8
        if body + length > len(data):
            raise MediaError("malformed")
        if kind == b"VP8X":
            if data[body] & 0x02:
                raise MediaError("unsupported_type")
            size = (1 + int.from_bytes(data[body + 4:body + 7], "little"),
                    1 + int.from_bytes(data[body + 7:body + 10], "little"))
        elif kind == b"VP8L" and size == (0, 0):
            bits, = struct.unpack_from("<I", data, body + 1)
            size = (1 + (bits & 0x3FFF), 1 + (bits >> 14 & 0x3FFF))
        elif kind == b"VP8 " and size == (0, 0):
            w, h = struct.unpack_from("<HH", data, body + 6)
            size = (w & 0x3FFF, h & 0x3FFF)
        elif kind in {b"ANIM", b"ANMF"}:
            raise MediaError("unsupported_type")
        credentials |= kind == b"C2PA"
        at = body + length + (length & 1)
    return Media("WEBP", *size, credentials, data)
