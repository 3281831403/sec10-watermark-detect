"""Public contract tests for text watermark detection."""

from __future__ import annotations

import hashlib
import unicodedata

import pytest

from watermark import (
    advance_session,
    attach_marks,
    decode_payload,
    detect,
    extract_bits,
    normalize_text,
    open_session,
    verify_digest,
    watermark_digest,
)

ZERO = "\u200b"
ONE = "\u200c"
SEP = "\u200d"

HOST = (
    "Quarterly revenue grew in every region while the support backlog shrank "
    "and hiring stayed flat across all four product lines this period"
)


def bits_for(payload):
    return format(len(payload), "07b") + "".join(format(ord(char), "07b") for char in payload)


def host_form(text):
    value = "".join(char for char in text if char not in (ZERO, ONE, SEP))
    value = unicodedata.normalize("NFC", value)
    return " ".join(value.split()).casefold()


def digest_for(text, payload):
    return hashlib.sha256((host_form(text) + "|" + bits_for(payload)).encode("utf-8")).hexdigest()


def envelope(text, digest, issued="2027-01-01", ttl=30, now="2027-01-10"):
    return {"text": text, "digest": digest, "issued": issued, "ttl": ttl, "now": now}


def test_host_form_strips_marks_and_folds_forms() -> None:
    marked = attach_marks(HOST, "A")
    assert normalize_text(marked) == normalize_text(HOST)
    assert normalize_text("  " + HOST.upper().replace(" ", "   ") + "  ") == normalize_text(HOST)
    assert normalize_text("cafe\u0301 report") == normalize_text("caf\u00e9 report")
    assert normalize_text(normalize_text(marked)) == normalize_text(marked)


def test_marks_round_trip_and_pairs_are_balanced() -> None:
    marked = attach_marks(HOST, "ab")
    assert extract_bits(marked) == bits_for("ab")
    assert decode_payload(extract_bits(marked)) == "ab"
    with pytest.raises(ValueError):
        extract_bits(HOST + ZERO)


def test_digest_binds_host_and_payload() -> None:
    marked = attach_marks(HOST, "ab")
    base = watermark_digest(HOST, "ab")
    assert base == digest_for(HOST, "ab")
    assert watermark_digest(marked, "ab") == base
    assert watermark_digest("  " + HOST.upper() + "  ", "ab") == base
    assert verify_digest(HOST, "ab", base) is True
    flipped = base[:-1] + ("0" if base[-1] != "0" else "1")
    assert verify_digest(HOST, "ab", flipped) is False


def test_session_advances_one_stage_and_copies_state() -> None:
    session = open_session(HOST, digest_for(HOST, "ab"), "2027-01-01", 30, "2027-01-10")
    with pytest.raises(ValueError):
        advance_session(session, "decode")
    step = advance_session(session, "strip")
    assert step["stage"] == "strip"
    assert step["host"] == normalize_text(HOST)
    with pytest.raises(ValueError):
        advance_session(step, "strip")
    assert session["stage"] == "ingest"
    assert session["host"] is None


def test_detection_walks_every_stage() -> None:
    marked = attach_marks(HOST, "ab")
    out = detect(envelope(marked, digest_for(marked, "ab")))
    assert out == {
        "verdict": "match",
        "stage": "verdict",
        "reason": "",
        "payload": "ab",
        "marks": 42,
        "bits": 21,
        "digest_ok": True,
        "fresh": True,
    }