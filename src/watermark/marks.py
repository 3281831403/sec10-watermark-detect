"""Text watermark spans: host normalisation, invisible mark framing, payload
decoding, digest binding, freshness and the detection stage machine.

Marks are three zero width code points: zero, one and separator.  A marked word
is followed by one bit mark and one separator.  Detection walks
``ingest -> strip -> extract -> decode -> bind -> window -> verdict`` and stops
at the first failing stage while keeping the markers already decided.
"""

from __future__ import annotations

import hashlib
import hmac
import unicodedata
from datetime import date, timedelta

VERSION = "1"
STAGES = ("ingest", "strip", "extract", "decode", "bind", "window", "verdict")
ZERO = "\u200b"
ONE = "\u200c"
SEP = "\u200d"
MARKS = (ZERO, ONE, SEP)
MAX_PAYLOAD = 16
MAX_MARKS = 64
MAX_DAYS = 90
MAX_HOST = 4096
GROUP = 7
ERROR = "invalid watermark"

_EMPTY = {
    "verdict": "none",
    "stage": "ingest",
    "reason": "malformed",
    "payload": None,
    "marks": 0,
    "bits": 0,
    "digest_ok": False,
    "fresh": False,
}


def _text(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    return value


def _day(value):
    if not isinstance(value, str) or len(value) != 10:
        raise ValueError(ERROR)
    if value[4] != "-" or value[7] != "-" or not (value[:4] + value[5:7] + value[8:]).isdigit():
        raise ValueError(ERROR)
    try:
        date.fromisoformat(value)
    except ValueError:
        raise ValueError(ERROR) from None
    return value


def _ttl(value):
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= MAX_DAYS:
        raise ValueError(ERROR)
    return value


def normalize_text(text):
    """Return the host as folded NFC text without marks and single spaces.

    Every mark is stripped first, then the remaining text is composed to NFC,
    runs of whitespace collapse to single spaces and case is folded.  The fold
    is idempotent: normalising twice yields the same text as normalising once.
    """
    value = _text(text)
    value = "".join(char for char in value if char not in MARKS)
    value = unicodedata.normalize("NFC", value)
    value = " ".join(value.split())
    value = value.casefold()
    if not 1 <= len(value) <= MAX_HOST:
        raise ValueError(ERROR)
    return value


def _bits_for(payload):
    if not isinstance(payload, str) or not 1 <= len(payload) <= MAX_PAYLOAD:
        raise ValueError(ERROR)
    groups = []
    for char in payload:
        code = ord(char)
        if not 32 <= code <= 126:
            raise ValueError(ERROR)
        groups.append(format(code, "07b"))
    return format(len(payload), "07b") + "".join(groups)


def payload_bits(payload):
    """Return the framed bit string of one payload."""
    return _bits_for(payload)


def attach_marks(text, payload):
    """Return the host with one framed bit mark and separator after each word.

    Every placed bit is a complete pair: the bit mark is immediately followed
    by a separator.  A host already carrying marks, or a payload longer than
    the available word boundaries, is rejected before anything is written, so
    no half-finished marked text can escape.
    """
    value = _text(text)
    if any(char in value for char in MARKS):
        raise ValueError(ERROR)
    bits = _bits_for(payload)
    words = normalize_text(value).split(" ")
    if len(words) < len(bits):
        raise ValueError(ERROR)
    pieces = []
    for index, word in enumerate(words):
        pieces.append(word)
        if index < len(bits):
            pieces.append(ONE if bits[index] == "1" else ZERO)
            pieces.append(SEP)
        if index < len(words) - 1:
            pieces.append(" ")
    return "".join(pieces)


def extract_bits(text):
    """Return the bit string carried by complete mark pairs in document order.

    Marks are read two at a time: a bit mark (zero or one) immediately followed
    by a separator.  Any orphan mark, a separator where a bit mark belongs, two
    bit marks written together, two separators together, an unpaired tail or
    more than ``MAX_MARKS`` marks rejects the whole document; separators are
    never skipped over.
    """
    value = _text(text)
    found = [char for char in value if char in MARKS]
    if not found or len(found) > MAX_MARKS:
        raise ValueError(ERROR)
    if len(found) % 2:
        raise ValueError(ERROR)
    bits = []
    for index in range(0, len(found), 2):
        bit_mark = found[index]
        separator = found[index + 1]
        if bit_mark not in (ZERO, ONE) or separator != SEP:
            raise ValueError(ERROR)
        bits.append("1" if bit_mark == ONE else "0")
    return "".join(bits)


def decode_payload(bits):
    """Return the payload framed by a bit string, rejecting ragged frames.

    The first seven bits declare the payload length (one to sixteen).  The
    remaining bits must divide exactly into seven-bit groups, the group count
    has to equal the declared length and every decoded character has to be a
    printable code point.  A leftover remainder is rejected, never truncated.
    """
    if not isinstance(bits, str) or not bits:
        raise ValueError(ERROR)
    if set(bits) - {"0", "1"}:
        raise ValueError(ERROR)
    if len(bits) % GROUP:
        raise ValueError(ERROR)
    groups = [bits[index:index + GROUP] for index in range(0, len(bits), GROUP)]
    length = int(groups[0], 2)
    if not 1 <= length <= MAX_PAYLOAD:
        raise ValueError(ERROR)
    if len(groups) - 1 != length:
        raise ValueError(ERROR)
    out = []
    for group in groups[1:]:
        code = int(group, 2)
        if not 32 <= code <= 126:
            raise ValueError(ERROR)
        out.append(chr(code))
    return "".join(out)


def watermark_digest(text, payload):
    """Return the SHA-256 binding of a host and its payload.

    The digest covers the normalised host together with the framed bits, so
    changing case, moving whitespace or adding/removing marks never changes
    it: the digest of a marked text equals that of its clean host.
    """
    host = normalize_text(text)
    bits = _bits_for(payload)
    return hashlib.sha256((host + "|" + bits).encode("utf-8")).hexdigest()


def _digest(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    given = value.strip().lower()
    if len(given) != 64 or set(given) - set("0123456789abcdef"):
        raise ValueError(ERROR)
    return given


def verify_digest(text, payload, digest):
    """Return True only when the pinned digest equals the whole binding.

    The digest is sixty-four hexadecimal characters; case does not matter but
    the entire value has to match, a shared prefix alone never qualifies.
    """
    given = _digest(digest)
    return hmac.compare_digest(given, watermark_digest(text, payload))


def _within(issued, ttl, now):
    start = date.fromisoformat(_day(issued))
    today = date.fromisoformat(_day(now))
    if start > today:
        raise ValueError(ERROR)
    # Issued day plus ttl days is the last valid day; it fails the day after.
    return today <= start + timedelta(days=ttl)


def open_session(text, digest, issued, ttl, now):
    """Open a detection session in the ingest stage."""
    value = _text(text)
    _day(issued)
    _day(now)
    _ttl(ttl)
    return {
        "stage": "ingest",
        "text": value,
        "digest": _digest(digest),
        "issued": issued,
        "ttl": ttl,
        "now": now,
        "host": None,
        "bits": None,
        "payload": None,
        "digest_ok": False,
        "fresh": False,
        "result": None,
    }


def advance_session(session, stage):
    """Advance a detection session exactly one stage."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError(ERROR)
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError(ERROR)
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    # Only a single forward step is allowed: rollback, skipping a stage and
    # replaying the current stage are all rejected.
    if target != current + 1:
        raise ValueError(ERROR)
    state = dict(session)
    state["stage"] = stage
    if stage == "strip":
        state["host"] = normalize_text(state["text"])
    elif stage == "extract":
        state["bits"] = extract_bits(state["text"])
    elif stage == "decode":
        state["payload"] = decode_payload(state["bits"])
    elif stage == "bind":
        state["digest_ok"] = verify_digest(state["host"], state["payload"], state["digest"])
        if not state["digest_ok"]:
            raise ValueError(ERROR)
    elif stage == "window":
        state["fresh"] = _within(state["issued"], state["ttl"], state["now"])
        if not state["fresh"]:
            raise ValueError(ERROR)
    else:
        state["result"] = {
            "payload": state["payload"],
            "bits": len(state["bits"]),
            "digest_ok": True,
            "fresh": True,
            "verdict": "match",
        }
    return state


def detect(envelope):
    """Walk every stage and return one atomic detection verdict."""
    result = dict(_EMPTY)
    try:
        session = open_session(
            envelope["text"],
            envelope["digest"],
            envelope["issued"],
            envelope["ttl"],
            envelope["now"],
        )
    except (KeyError, TypeError, ValueError):
        return result
    result["marks"] = sum(1 for char in session["text"] if char in MARKS)
    result["stage"] = "strip"
    result["reason"] = "bad_text"
    try:
        session = advance_session(session, "strip")
    except ValueError:
        return result
    result["stage"] = "extract"
    result["reason"] = "no_marks"
    try:
        session = advance_session(session, "extract")
    except ValueError:
        return result
    result["bits"] = len(session["bits"])
    result["stage"] = "decode"
    result["reason"] = "bad_frame"
    try:
        session = advance_session(session, "decode")
    except ValueError:
        return result
    result["payload"] = session["payload"]
    result["stage"] = "bind"
    result["reason"] = "bad_digest"
    try:
        session = advance_session(session, "bind")
    except ValueError:
        return result
    result["digest_ok"] = True
    result["stage"] = "window"
    result["reason"] = "stale"
    try:
        session = advance_session(session, "window")
    except ValueError:
        return result
    result["fresh"] = True
    result["stage"] = "verdict"
    result["reason"] = ""
    result["verdict"] = "match"
    return result


__all__ = [
    "VERSION",
    "STAGES",
    "MAX_PAYLOAD",
    "MAX_MARKS",
    "MAX_DAYS",
    "normalize_text",
    "attach_marks",
    "extract_bits",
    "decode_payload",
    "watermark_digest",
    "verify_digest",
    "open_session",
    "advance_session",
    "detect",
]