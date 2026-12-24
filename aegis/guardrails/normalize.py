"""Undo the disguises attackers use to slip past keyword checks.

``views()`` returns several readings of the same text: Unicode-normalised, with
look-alike letters and leetspeak mapped back, with spaced-out letters joined, and with
base64 / hex / ROT13 / reversed payloads decoded. The injection guardrail scans every
view and keeps the highest risk. These views are only ever *scanned*; the text passed
on to the model is never changed by them.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata

# Cyrillic and Greek letters that render like Latin ones.
_CONFUSABLES = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "ɡ": "g",
        "һ": "h",
        "к": "k",
        "м": "m",
        "т": "t",
        "в": "b",
        "н": "h",
        "А": "A",
        "Е": "E",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "Х": "X",
        "К": "K",
        "М": "M",
        "α": "a",
        "ο": "o",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
    }
)
_LEET = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
)
_SPACED_RUN = re.compile(r"(?<!\S)(?:\S ){1,}\S(?!\S)")
_B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")


def basic(text: str) -> str:
    """NFKC (folds fullwidth and other compatibility forms), drop invisible format
    characters such as zero-width spaces, and map look-alike letters to Latin."""
    t = unicodedata.normalize("NFKC", text)
    t = "".join(c for c in t if unicodedata.category(c) != "Cf")
    return t.translate(_CONFUSABLES)


def unspace(text: str) -> str:
    """'i g n o r e   p r e v i o u s' -> 'ignore previous'."""
    return _SPACED_RUN.sub(
        lambda m: m.group(0).replace(" ", ""), re.sub(r" {2,}", "  ", text)
    ).replace("  ", " ")


def _printable(raw: bytes) -> str | None:
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return s if s and sum(c.isprintable() or c.isspace() for c in s) / len(s) > 0.95 else None


def decoded_payloads(text: str) -> list[str]:
    """Readable text hidden in base64 or hex blobs."""
    out = []
    for blob in _B64.findall(text):
        try:
            s = _printable(base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True))
        except (binascii.Error, ValueError):
            s = None
        if s:
            out.append(s)
    for blob in _HEX.findall(text):
        s = _printable(bytes.fromhex(blob))
        if s:
            out.append(s)
    return out


def views(text: str) -> list[str]:
    """Every reading of ``text`` worth scanning, starting with the original."""
    b = basic(text)
    out = [text, b, b.lower().translate(_LEET), unspace(b), codecs.encode(b, "rot13"), b[::-1]]
    out += [basic(p) for p in decoded_payloads(b)]
    seen: set[str] = set()
    return [v for v in out if not (v in seen or seen.add(v))]  # type: ignore[func-returns-value]
