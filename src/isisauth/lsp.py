"""IS-IS LSP authentication: system id, digest, lifetime and sequence.

An LSP record carries ``sysid``, ``seq``, ``remaining``, ``overload``,
``auth`` and ``digest``.  The digest is an HMAC-SHA256 over
``sysid|seq|remaining|overload|auth`` with the overload bit written as 0 or 1.

``evaluate`` walks parse, sysid, digest, lifetime, sequence, state and settle.
"""

from __future__ import annotations

import hashlib
import hmac
import re

VERSION = "1"
MAX_FIELDS = 6
MAX_SEQ = 4294967295
MAX_REMAINING = 65535
MAX_ELAPSED = 65535
AUTH_TYPES = ("cleartext", "hmac-md5", "hmac-sha256")
STATES = ("unknown", "authenticated", "rejected", "purged")
EVENTS = ("accept", "reject", "purge", "reload")
TERMINAL = ("purged",)
_REQUIRED = ("sysid", "seq", "remaining", "overload", "auth", "digest")
_HEX = set("0123456789abcdef")
_SYSID = re.compile(r"^([0-9a-f]{4}\.){2}[0-9a-f]{4}$")
_TRANSITIONS = {
    ("unknown", "accept"): "authenticated",
    ("unknown", "reject"): "rejected",
    ("authenticated", "purge"): "purged",
    ("rejected", "reload"): "unknown",
}
_NEED_STATE = {"accept": ("unknown",), "reject": ("unknown",),
               "purge": ("authenticated",), "reload": ("rejected",)}
_ERROR = "invalid isis lsp"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "sysid": None,
    "seq": None,
    "remaining": None,
    "digest_ok": False,
    "state": None,
}


def normalize_sysid(text):
    """Return the six byte system id in three dotted groups of four."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    value = text.strip().lower()
    if "." in value:
        groups = value.split(".")
        if len(groups) != 3 or any(len(group) != 4 for group in groups):
            raise ValueError(_ERROR)
        digits = "".join(groups)
    else:
        digits = value
    if len(digits) != 12 or not set(digits) <= _HEX:
        raise ValueError(_ERROR)
    return digits[0:4] + "." + digits[4:8] + "." + digits[8:12]


def _number(text, maximum):
    if not isinstance(text, str) or not text or not text.isascii() \
            or not text.isdigit():
        raise ValueError(_ERROR)
    if len(text) > 1 and text[0] == "0":
        raise ValueError(_ERROR)
    value = int(text)
    if not 0 <= value <= maximum:
        raise ValueError(_ERROR)
    return value


def _seq(text):
    value = _number(text, MAX_SEQ)
    if value < 1:
        raise ValueError(_ERROR)
    return value


def parse_lsp(text):
    """Split the LSP record and enforce the field shapes."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    if len(seen) > MAX_FIELDS:
        raise ValueError(_ERROR)
    for key in _REQUIRED:
        if key not in fields:
            raise ValueError(_ERROR)
    if fields["overload"] not in ("true", "false"):
        raise ValueError(_ERROR)
    auth = fields["auth"]
    if auth not in AUTH_TYPES:
        raise ValueError(_ERROR)
    digest = fields["digest"].lower()
    if len(digest) != 64 or not set(digest) <= _HEX:
        raise ValueError(_ERROR)
    return {
        "sysid": fields["sysid"],
        "seq": _seq(fields["seq"]),
        "remaining": _number(fields["remaining"], MAX_REMAINING),
        "overload": fields["overload"] == "true",
        "auth": auth,
        "digest": digest,
        "fields": tuple(sorted(seen)),
    }


def auth_body(lsp):
    """Return the HMAC-SHA256 hex over the authenticated LSP body."""
    raw = "|".join(
        (
            lsp["sysid"],
            str(lsp["seq"]),
            str(lsp["remaining"]),
            "1" if lsp["overload"] else "0",
            lsp["auth"],
        )
    ).encode("utf-8")
    return raw


def verify_digest(lsp, key, digest=None):
    """Return True only when the LSP digest equals the computed one."""
    if not isinstance(key, str) or not key:
        raise ValueError(_ERROR)
    given = (lsp["digest"] if digest is None else digest).lower()
    if len(given) != 64 or not set(given) <= _HEX:
        return False
    expected = hmac.new(key.encode("utf-8"), auth_body(lsp), hashlib.sha256).hexdigest()
    return hmac.compare_digest(given, expected)


def lsp_remaining(remaining, elapsed):
    """Return the lifetime left after elapsed; overrun is illegal."""
    for value in (remaining, elapsed):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(_ERROR)
    if not 0 <= remaining <= MAX_REMAINING:
        raise ValueError(_ERROR)
    if not 0 <= elapsed <= MAX_ELAPSED:
        raise ValueError(_ERROR)
    if elapsed > remaining:
        raise ValueError(_ERROR)
    return remaining - elapsed


def seq_newer(current, candidate):
    """Return True when candidate is a strictly newer sequence number."""
    for value in (current, candidate):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(_ERROR)
        if not 1 <= value <= MAX_SEQ:
            raise ValueError(_ERROR)
    if candidate <= current:
        return False
    return candidate - current <= 0x7FFFFFFF


def lsp_step(state, event):
    """Return the successor state; purged is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic LSP verdict."""
    result = dict(_EMPTY)
    try:
        lsp = parse_lsp(text)
        state = ctx["state"]
        event = ctx["event"]
        key = ctx["key"]
        elapsed = ctx["elapsed"]
        current = ctx["current_seq"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "sysid"
    result["reason"] = "bad_sysid"
    try:
        sysid = normalize_sysid(lsp["sysid"])
    except ValueError:
        return result
    result["sysid"] = sysid
    result["stage"] = "digest"
    result["reason"] = "unsigned"
    body = dict(lsp, sysid=sysid)
    try:
        signed = verify_digest(body, key)
    except (ValueError, KeyError, TypeError):
        return result
    if not signed:
        result["reason"] = "bad_digest"
        return result
    result["digest_ok"] = True
    result["stage"] = "lifetime"
    result["reason"] = "expired"
    try:
        left = lsp_remaining(lsp["remaining"], elapsed)
    except (ValueError, KeyError, TypeError):
        return result
    if left <= 0:
        return result
    result["remaining"] = left
    result["stage"] = "sequence"
    result["reason"] = "stale_seq"
    try:
        fresh = seq_newer(current, lsp["seq"])
    except (ValueError, KeyError, TypeError):
        return result
    if not fresh:
        return result
    result["seq"] = lsp["seq"]
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = lsp_step(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "MAX_SEQ",
    "MAX_REMAINING",
    "AUTH_TYPES",
    "STATES",
    "EVENTS",
    "normalize_sysid",
    "parse_lsp",
    "auth_body",
    "verify_digest",
    "lsp_remaining",
    "seq_newer",
    "lsp_step",
    "evaluate",
]