"""Shared decoding and payload cleaning for the honeypots, analyzer and ML detector."""

import html
import re
from urllib.parse import unquote_plus

MAX_DECODE_PASSES = 3
MAX_PAYLOAD_CHARS = 4096

# Section markers written by web_honeypot.build_payload(); the " | " joiner must not count as a shell pipe.
PAYLOAD_SECTION = re.compile(r"(?:^|\s\|\s)(?:query|form|body):\s")


def to_text(data):
    """Decode bytes as UTF-8 with replacement characters; return anything else unchanged."""
    return data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data


def url_html_decode(value: str) -> str:
    """Repeatedly URL- and HTML-decode a value so double-encoded payloads are normalized."""
    decoded = value or ""
    for _ in range(MAX_DECODE_PASSES):
        next_value = html.unescape(unquote_plus(decoded))
        if next_value == decoded:
            break
        decoded = next_value
    return decoded


def clean_payload(payload: str, separator: str) -> str:
    """Replace payload section markers with separator, then URL- and HTML-decode."""
    return url_html_decode(PAYLOAD_SECTION.sub(separator, payload or ""))


def clip_payload(text: str) -> str:
    return (text or "")[:MAX_PAYLOAD_CHARS]
