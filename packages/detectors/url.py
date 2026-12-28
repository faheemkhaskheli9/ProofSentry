"""Local URL analysis. Nothing here resolves, fetches or discloses a submitted address."""

import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

import idna
from publicsuffixlist import PublicSuffixList

from .normalize import LOOKALIKES
from .redact import redact
from .types import Check, Finding, Output

VERSION = "url-1"
_DATA = json.loads(Path(__file__).with_name("brands-v1.json").read_text("utf-8"))
_LURES = set(_DATA["lure_words"])
_SHORTENERS = set(_DATA["shorteners"])
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "$": "s"})
_DOWNLOADS = (".apk", ".exe", ".scr", ".msi", ".bat", ".cmd", ".js", ".vbs", ".jar", ".dmg", ".iso", ".xapk")
MAX_URLS = 20

LIMITS = {
    "URL_USERINFO": "Text before @ is not the destination; the site after it was not visited.",
    "URL_IP_ADDRESS": "Some internal or test systems use numeric addresses legitimately.",
    "URL_MIXED_SCRIPT": "Some legitimate names combine alphabets.",
    "URL_BRAND_LOOKALIKE": "Compared with a small list of names; ownership of the site was not verified.",
    "URL_BRAND_IN_SUBDOMAIN": "Compared with a small list of names; ownership of the site was not verified.",
    "URL_BRAND_SIMILAR": "Similar spelling can be a coincidence; ownership was not verified.",
    "URL_BRAND_IN_PATH": "Legitimate pages can mention other organisations.",
    "URL_MALFORMED_HOST": "The address could not be interpreted reliably.",
    "URL_UNUSUAL_PORT": "Some legitimate services use non-standard ports.",
    "URL_SHORTENER": "Short links are common in legitimate messages; the destination was not opened.",
    "URL_NESTED": "Redirect links are common in legitimate mail; the destination was not opened.",
    "URL_APP_DOWNLOAD": "The file was not downloaded or scanned.",
    "URL_LURE_WORDS": "Legitimate sites can use the same words.",
    "URL_INTERNATIONAL_NAME": "International names are normal in many languages.",
}


@lru_cache
def _suffixes() -> PublicSuffixList:
    return PublicSuffixList(accept_unknown=False)


def _ip(host: str) -> bool:
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host.split("%")[0])
        return True
    except ValueError:
        pass
    # Browsers also accept decimal, octal, hexadecimal and shortened forms.
    parts = host.rstrip(".").split(".")
    return len(parts) <= 4 and all(re.fullmatch(r"0x[0-9a-f]*|\d+", p, re.I) for p in parts)


def _scripts(label: str) -> set[str]:
    return {unicodedata.name(c, "UNKNOWN").split()[0] for c in label if c.isalpha()}


def _skeleton(label: str) -> str:
    plain = "".join(c for c in unicodedata.normalize("NFKD", label) if unicodedata.category(c) != "Mn")
    return plain.casefold().translate(LOOKALIKES).translate(_LEET).replace("rn", "m").replace("vv", "w")


def _close(a: str, b: str) -> bool:
    """True for one insertion, deletion, substitution or adjacent swap."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    return (a[i + 1:] == b[i + 1:] or a[i:] == b[i + 1:] or a[i + 1:] == b[i:]
            or (a[i + 2:] == b[i + 2:] and a[i:i + 2] == b[i:i + 2][::-1]))


@dataclass(frozen=True)
class Host:
    ascii: str
    unicode: str
    registrable: str
    is_ip: bool
    valid: bool


def parse_host(raw: str) -> Host:
    name = unicodedata.normalize("NFKC", unquote(raw)).casefold().rstrip(".")
    if _ip(name):
        return Host(name, name, name, True, True)
    try:
        ascii_name = idna.encode(name, uts46=True).decode()
        unicode_name = idna.decode(ascii_name)
        valid = True
    except (idna.IDNAError, UnicodeError):
        # Underscores and similar are invalid names, but browsers may still open them.
        ascii_name = unicode_name = name
        valid = bool(re.fullmatch(r"[a-z0-9._-]+", name)) and "xn--" not in name
    registrable = _suffixes().privatesuffix(ascii_name) or ascii_name
    return Host(ascii_name, unicode_name, registrable, False, valid)


def _brand_findings(host: Host) -> list[tuple[str, str]]:
    if any(host.registrable == d or host.ascii == d or host.ascii.endswith("." + d)
           for b in _DATA["brands"] for d in b["domains"]):
        return []
    try:
        registrable = idna.decode(host.registrable) if "xn--" in host.registrable else host.registrable
    except idna.IDNAError:
        registrable = host.registrable
    owner = registrable.split(".")[0]
    subdomain = host.unicode[:-len(registrable)].rstrip(".") if host.unicode.endswith(registrable) else ""
    owner_parts = [p for p in re.split(r"[-_]", owner) if p]
    sub_parts = [p for p in re.split(r"[-_.]", subdomain) if p]
    lure = bool(_LURES & {_skeleton(p) for p in owner_parts + sub_parts} | _LURES & set(owner_parts + sub_parts))
    for brand in _DATA["brands"]:
        name, short = brand["name"], brand.get("short", False)
        owner_match = any(name in (p, _skeleton(p)) for p in owner_parts)
        if owner_match and (not short or lure or owner != name and _skeleton(owner) == name):
            return [("URL_BRAND_LOOKALIKE", "high")]
        if any(name in (p, _skeleton(p)) for p in sub_parts) and (not short or lure):
            return [("URL_BRAND_IN_SUBDOMAIN", "high")]
        if short:
            # hbl.verify.example and hblverify.example
            if any(p.startswith(name) and p[len(name):] in _LURES for p in owner_parts + sub_parts):
                return [("URL_BRAND_LOOKALIKE", "high")]
            continue
        parts = owner_parts + sub_parts
        if len(name) >= 6 and any(name in _skeleton(p) for p in parts):
            return [("URL_BRAND_LOOKALIKE", "high")] if lure or any(
                w in _skeleton(p) for p in parts for w in _LURES) else [("URL_BRAND_SIMILAR", "medium")]
        if len(name) >= 6 and any(_close(_skeleton(p), name) for p in parts):
            return [("URL_BRAND_SIMILAR", "medium")]
    return []


def display(url: str) -> str:
    """Host only: credentials, paths, queries and fragments may hold personal data."""
    parts = urlsplit(url)
    host = parse_host(parts.hostname or "")
    shown = host.ascii if host.ascii == host.unicode else f"{host.ascii} ({host.unicode})"
    more = "/…" if parts.path.strip("/") or parts.query or parts.fragment else ""
    return redact(f"{shown}{more}") if not host.is_ip else f"{shown}{more}"[:140]


def analyze(url: str, source: str, span: tuple[int, int] | None = None) -> list[Finding]:
    try:
        parts = urlsplit(url)
        raw_host, port = parts.hostname or "", parts.port
    except ValueError:
        return [Finding("URL_MALFORMED_HOST", "medium", "observed_fact", "[unreadable link]", source, VERSION,
                        LIMITS["URL_MALFORMED_HOST"], span, "malformed")]
    host = parse_host(raw_host)
    found: list[tuple[str, str]] = []
    if "@" in parts.netloc:
        found.append(("URL_USERINFO", "high"))
    if host.is_ip:
        found.append(("URL_IP_ADDRESS", "medium"))
    elif not host.valid:
        found.append(("URL_MALFORMED_HOST", "medium"))
    else:
        labels = host.unicode.split(".")
        if any(len(_scripts(label)) > 1 for label in labels):
            found.append(("URL_MIXED_SCRIPT", "high"))
        elif host.ascii != host.unicode:
            found.append(("URL_INTERNATIONAL_NAME", "info"))
        brand = _brand_findings(host)
        found += brand
        if host.registrable in _SHORTENERS or host.ascii in _SHORTENERS:
            found.append(("URL_SHORTENER", "low"))
        tokens = set(re.split(r"[-_.]", host.unicode))
        if not brand and len(tokens & _LURES) >= 2:
            found.append(("URL_LURE_WORDS", "low"))
        official = {d for b in _DATA["brands"] for d in b["domains"]}
        path = set(re.split(r"\W+|_", unquote(parts.path).casefold()))
        if not brand and host.registrable not in official and any(
                b["name"] in path for b in _DATA["brands"] if not b.get("short")):
            found.append(("URL_BRAND_IN_PATH", "low"))
    if port not in (None, 80, 443):
        found.append(("URL_UNUSUAL_PORT", "low"))
    if any(re.match(r"(?i)(https?:)?//", v) for _, v in parse_qsl(parts.query)) or re.search(
            r"(?i)https?:/", unquote(parts.path)):
        found.append(("URL_NESTED", "low"))
    if unquote(parts.path).casefold().endswith(_DOWNLOADS):
        found.append(("URL_APP_DOWNLOAD", "medium"))
    excerpt = display(url)
    return [Finding(code, severity, "observed_fact" if code in {
                "URL_USERINFO", "URL_IP_ADDRESS", "URL_UNUSUAL_PORT", "URL_SHORTENER", "URL_NESTED",
                "URL_INTERNATIONAL_NAME", "URL_APP_DOWNLOAD", "URL_MALFORMED_HOST"} else "heuristic",
                excerpt, source, VERSION, LIMITS[code], span, host.ascii) for code, severity in found]


_CANDIDATE = re.compile(
    r"(?i)(?P<scheme>h[tx]{2}ps?\s?:\s?//|https?\[:\]//)[^\s<>\"'،۔]+"
    r"|(?<![\w@.-])(?:[^\W_](?:[\w-]{0,61}[^\W_])?(?:\.|\[\.\]|\(\.\)|\[dot\]))+[^\W\d_]{2,24}"
    r"(?::\d{1,5})?(?:[/?#][^\s<>\"'،۔]*)?(?![\w@])")


def extract(text: str) -> list[tuple[str, tuple[int, int]]]:
    """Find explicit, defanged and bare links. Bare names need a known public suffix."""
    links, seen = [], set()
    for match in _CANDIDATE.finditer(text):
        raw = match.group().rstrip(".,;:!?)]}'\"*")
        url = re.sub(r"(?i)\[\.\]|\(\.\)|\[dot\]", ".", raw)
        if match["scheme"]:
            url = re.sub(r"(?i)^h[tx]{2}p(s?)\s?\[?:\]?\s?//", r"http\1://", url)
        else:
            name = re.split(r"[/?#:]", url)[0]
            suffix = name.rsplit(".", 1)[-1]
            # "done.So" is a missing space, not a link to .so.
            if (suffix != suffix.lower() and name != name.upper()) or not _suffixes().privatesuffix(
                    parse_host(name).ascii):
                continue
            url = "http://" + url
        try:
            if not urlsplit(url).hostname:
                continue
        except ValueError:
            pass
        if url not in seen:
            seen.add(url)
            links.append((url, (match.start(), match.start() + len(raw))))
    return links


def detect_urls(links: list[tuple[str, tuple[int, int] | None]], source: str) -> Output:
    output = Output()
    for url, span in links[:MAX_URLS]:
        output.findings += analyze(url, source, span)
    if links:
        output.checks.append(Check("url_structure", "completed", VERSION,
                                   "link_limit_reached" if len(links) > MAX_URLS
                                   else "read_from_image" if source == "ocr" else None))
        # No provider has passed licence and privacy review, so nothing is disclosed.
        output.checks.append(Check("url_reputation", "unavailable", VERSION, "no_approved_provider"))
    return output
