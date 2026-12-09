"""Quote-checked claim admission: a rule or claim is kept only when its words are really in its source.

admit() checks one candidate with no model and no network. The quote must appear in the source turn after case and
whitespace are evened out, or, for a file-backed claim, at the exact byte or line span it names. A validity window
must use explicit UTC offsets and end after it starts. Matching is by whole words, so a quote cannot end inside a
longer word of the source. Each rejection carries one reason code from REASONS.
"""

import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

REASONS = ("missing_source", "quote_not_in_source", "span_mismatch", "invalid_temporal_window",
           "future_valid_from_after_valid_until")


@lru_cache(maxsize=4096)
def _parse(value):
    stamp = datetime.fromisoformat(value.strip())
    if stamp.tzinfo is None:
        raise ValueError("a validity time needs a UTC offset, such as 2026-11-15T00:00:00Z")
    return _to_utc(stamp)


def _to_utc(stamp):
    try:
        return stamp.astimezone(timezone.utc)
    except OverflowError:
        raise ValueError("a validity time is out of range") from None


def utc(value):
    """An aware UTC datetime from an ISO-8601 time with Z or an offset; ValueError for anything else."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("a validity time needs a UTC offset")
        return _to_utc(value)
    if not isinstance(value, str):
        raise ValueError("a validity time is an ISO-8601 string")
    return _parse(value)


def window_reason(valid_from=None, valid_until=None):
    """'' for a usable window, else invalid_temporal_window or future_valid_from_after_valid_until."""
    try:
        start = utc(valid_from) if valid_from else None
        end = utc(valid_until) if valid_until else None
    except ValueError:
        return "invalid_temporal_window"
    return "future_valid_from_after_valid_until" if start and end and end <= start else ""


def in_window(valid_from, valid_until, at):
    """True iff (valid_from is None or valid_from <= at) and (valid_until is None or at < valid_until). A value
    that cannot be read keeps the claim out."""
    if not valid_from and not valid_until:
        return True
    try:
        at = utc(at)
        return (not valid_from or utc(valid_from) <= at) and (not valid_until or at < utc(valid_until))
    except ValueError:
        return False


def _even(text):
    return " ".join(text.casefold().split())


def _within(wanted, text):
    return re.search(r"(?<!\w)" + re.escape(wanted) + r"(?!\w)", _even(text)) is not None


def _joined(left, right):
    return re.fullmatch(r"\w\w", left + right) is not None


def admit(quote, *, source_text=None, path=None, byte_lo=None, byte_hi=None, line_lo=None, line_hi=None,
          valid_from=None, valid_until=None):
    """(True, '') when the claim is grounded, else (False, reason). With path and a byte span, the bytes there must
    be the quote, start and end on word edges, and sit inside the stated lines; with path and lines only, the quote
    must be inside those lines; with path alone it must be somewhere in the file."""
    reason = window_reason(valid_from, valid_until)
    if reason:
        return False, reason
    if source_text is None and path is None:
        return False, "missing_source"
    wanted = _even(quote) if isinstance(quote, str) else ""
    if not wanted:
        return False, "quote_not_in_source"
    if path is None:
        return (True, "") if _within(wanted, source_text) else (False, "quote_not_in_source")
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return False, "missing_source"
    if byte_lo is None and byte_hi is None and line_lo is None and line_hi is None:
        return (True, "") if _within(wanted, raw.decode("utf-8", "replace")) else (False, "quote_not_in_source")
    if byte_lo is None and byte_hi is None:
        lines = raw.split(b"\n")
        last = line_hi if line_hi is not None else line_lo
        if not (isinstance(line_lo, int) and isinstance(last, int) and 1 <= line_lo <= last <= len(lines)):
            return False, "span_mismatch"
        found = _within(wanted, b"\n".join(lines[line_lo - 1:last]).decode("utf-8", "replace"))
        return (True, "") if found else (False, "span_mismatch")
    if not (isinstance(byte_lo, int) and isinstance(byte_hi, int) and 0 <= byte_lo < byte_hi <= len(raw)):
        return False, "span_mismatch"
    try:
        span = raw[byte_lo:byte_hi].decode("utf-8")
    except UnicodeDecodeError:
        return False, "span_mismatch"
    before = raw[max(0, byte_lo - 4):byte_lo].decode("utf-8", "ignore")[-1:]
    after = raw[byte_hi:byte_hi + 4].decode("utf-8", "ignore")[:1]
    if _even(span) != wanted or _joined(before, span[:1]) or _joined(span[-1:], after):
        return False, "span_mismatch"
    if line_lo is not None or line_hi is not None:
        first = raw.count(b"\n", 0, byte_lo) + 1
        last = first + raw.count(b"\n", byte_lo, byte_hi)
        if (first, last) != (line_lo, line_hi if line_hi is not None else line_lo):
            return False, "span_mismatch"
    return True, ""
