"""Public interface, re-exported from the implementation module."""

from .marks import (
    VERSION,
    STAGES,
    MAX_PAYLOAD,
    MAX_MARKS,
    MAX_DAYS,
    normalize_text,
    attach_marks,
    extract_bits,
    decode_payload,
    watermark_digest,
    verify_digest,
    open_session,
    advance_session,
    detect,
)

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