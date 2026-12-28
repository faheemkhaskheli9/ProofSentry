"""Deterministic policy. The same findings and checks always give the same concern level.

No detector, model or submitted text can set a level or an action directly.
"""

from dataclasses import dataclass, replace

from packages.detectors.types import Check, Finding

VERSION = "policy-3"

STRONG = {"CREDENTIAL_REQUEST", "ADVANCE_FEE", "UNUSUAL_PAYMENT", "REMOTE_ACCESS", "EXTORTION",
          "URL_USERINFO", "URL_BRAND_LOOKALIKE", "URL_BRAND_IN_SUBDOMAIN", "URL_MIXED_SCRIPT"}
CONTEXT = {"URGENCY", "THREAT", "IMPERSONATION", "NEW_NUMBER", "PRIZE", "UNREALISTIC_OFFER", "SECRECY",
           "ASSESSMENT_MANIPULATION", "AVOIDS_CHECKS", "MISDIRECTED_MONEY", "URL_BRAND_SIMILAR", "URL_IP_ADDRESS", "URL_APP_DOWNLOAD",
           "URL_MALFORMED_HOST"}
WEAK_ASK = {"PAYMENT_REQUEST", "LINK_LURE"}
MEDIUM_URL = {"URL_BRAND_SIMILAR", "URL_IP_ADDRESS", "URL_APP_DOWNLOAD", "URL_MALFORMED_HOST"}
# The wording model may raise caution by itself but never corroborates or reaches "high".
MODEL = {"SCAM_LIKE_WORDING"}
_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
MAX_FINDINGS = 40


@dataclass(frozen=True)
class Decision:
    concern: str
    actions: tuple[str, ...]
    findings: tuple[Finding, ...]
    version: str = VERSION


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """The same evidence seen in OCR, a QR code and text counts once."""
    best: dict[tuple[str, str], Finding] = {}
    for finding in findings:
        key = (finding.code, finding.subject or finding.code)
        if key not in best:
            best[key] = finding
    kept = [replace(f, excerpt=f.excerpt[:200]) for f in best.values()]
    return sorted(kept, key=lambda f: (_RANK[f.severity], f.code, f.subject))[:MAX_FINDINGS]


def decide(findings: list[Finding], checks: list[Check]) -> Decision:
    unique = deduplicate(findings)
    codes = {f.code for f in unique}
    strong, context, weak = codes & STRONG, codes & CONTEXT, codes & WEAK_ASK
    # Several URL signals about one link are one piece of context, not independent corroboration.
    strong_count = len({"URL" if c.startswith("URL_") else c for c in strong})
    context_count = len({"URL" if c.startswith("URL_") else c for c in context})
    if (strong_count and context_count) or strong_count >= 2 or (weak and context_count >= 2) or "EXTORTION" in codes:
        concern = "high"
    elif strong_count or context_count >= 2 or (weak and context_count) or codes & (MEDIUM_URL | MODEL):
        concern = "elevated"
    elif (checks and all(c.state == "completed" for c in checks if c.mandatory)
          and any(c.mandatory for c in checks) and "CONTEXT_GAP" not in codes):
        concern = "limited"
    else:
        # Absence of evidence with incomplete checks must never look reassuring.
        concern = "inconclusive"
    return Decision(concern, _actions(concern, codes, checks), tuple(unique))


def _actions(concern: str, codes: set[str], checks: list[Check]) -> tuple[str, ...]:
    actions: list[str] = []
    if "EXTORTION" in codes:
        actions += ["DO_NOT_PAY", "KEEP_EVIDENCE"]
    if concern in {"high", "elevated"}:
        if "CREDENTIAL_REQUEST" in codes:
            actions.append("DO_NOT_SHARE_CODES")
        if codes & {"ADVANCE_FEE", "UNUSUAL_PAYMENT", "PAYMENT_REQUEST"}:
            actions.append("DO_NOT_PAY")
        if "REMOTE_ACCESS" in codes:
            actions.append("DO_NOT_INSTALL")
        if "LINK_LURE" in codes or any(c.startswith("URL_") for c in codes):
            actions.append("DO_NOT_OPEN_LINK")
        if codes & {"NEW_NUMBER"}:
            actions.append("CALL_KNOWN_NUMBER")
        actions += ["VERIFY_SEPARATELY", "KEEP_EVIDENCE"]
    elif concern == "limited":
        actions += ["STAY_CAUTIOUS", "VERIFY_SEPARATELY"]
    else:
        states = {c.key: c.state for c in checks}
        actions.append("VERIFY_SEPARATELY")
        if states.get("url_reputation") == "unavailable":
            actions.append("DO_NOT_OPEN_LINK")
        if states.get("ocr", "completed") != "completed":
            actions.append("TYPE_TEXT")
        if "CONTEXT_GAP" in codes or states.get("text_patterns") == "unsupported":
            actions.append("ADD_CONTEXT")
    return tuple(dict.fromkeys(actions))
