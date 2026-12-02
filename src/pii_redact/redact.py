"""Replace detected personal data with labels, masks or keyed pseudonyms."""

import hashlib
import hmac
from collections.abc import Iterable
from typing import Literal

from pii_redact.detectors import Detector, Match, find_pii, select

Style = Literal["label", "mask", "hash"]
STYLES: tuple[Style, ...] = ("label", "mask", "hash")


class Redactor:
    """Configured redaction: which kinds to look for and how to replace them.

    Styles:

    - ``label`` (default): ``[EMAIL]``, ``[IBAN]``, ...
    - ``mask``: every letter and digit becomes ``*``; separators and length are kept.
    - ``hash``: ``[EMAIL:3f9a1c0b7d2e]``, an HMAC-SHA256 pseudonym. The same value always gets
      the same pseudonym (also when written with different separators or case), so redacted
      data can still be joined and counted. A secret ``key`` is required: an unkeyed hash of
      a CPF or phone number can be reversed by trying every possible number.
    """

    def __init__(
        self,
        *,
        kinds: Iterable[str] | None = None,
        locales: Iterable[str] | None = None,
        exclude: Iterable[str] = (),
        style: Style = "label",
        key: bytes | str | None = None,
        hash_length: int = 12,
    ) -> None:
        if style not in STYLES:
            raise ValueError(f"unknown style {style!r}; choose from {', '.join(STYLES)}")
        if isinstance(key, str):
            key = key.encode()
        if style == "hash" and not key:
            raise ValueError("style='hash' needs a non-empty secret key")
        if not 8 <= hash_length <= 64:
            raise ValueError("hash_length must be between 8 and 64")
        self.detectors: tuple[Detector, ...] = select(kinds, locales, exclude)
        self.style: Style = style
        self._key = key
        self._hash_length = hash_length

    def find(self, text: str) -> list[Match]:
        """Return the personal data found in ``text``, sorted by position."""
        return find_pii(text, self.detectors)

    def replacement(self, match: Match) -> str:
        """The string that replaces ``match`` in the redacted output."""
        label = match.kind.upper()
        if self.style == "mask":
            return "".join("*" if ch.isalnum() else ch for ch in match.value)
        if self.style == "hash":
            assert self._key is not None
            digest = hmac.new(
                self._key, f"{match.kind}:{normalize(match)}".encode(), hashlib.sha256
            ).hexdigest()
            return f"[{label}:{digest[: self._hash_length]}]"
        return f"[{label}]"

    def redact(self, text: str) -> str:
        """Return ``text`` with every match replaced."""
        return self.redact_with_matches(text)[0]

    def redact_with_matches(self, text: str) -> tuple[str, list[Match]]:
        """Redact ``text`` and also return the matches that were replaced."""
        matches = self.find(text)
        parts: list[str] = []
        pos = 0
        for m in matches:
            parts.append(text[pos : m.start])
            parts.append(self.replacement(m))
            pos = m.end
        parts.append(text[pos:])
        return "".join(parts), matches


def normalize(match: Match) -> str:
    """Canonical form of a value: emails lowercased, identifiers without separators."""
    if match.kind == "email":
        return match.value.lower()
    if match.kind == "phone":
        digits = "".join(ch for ch in match.value if ch.isdigit())
        return ("+" if match.value.startswith("+") else "") + digits
    if match.kind == "ipv4":
        return match.value
    return "".join(ch for ch in match.value if ch.isalnum()).upper()


def redact(
    text: str,
    *,
    kinds: Iterable[str] | None = None,
    locales: Iterable[str] | None = None,
    exclude: Iterable[str] = (),
    style: Style = "label",
    key: bytes | str | None = None,
) -> str:
    """One-shot helper: ``Redactor(...).redact(text)``."""
    return Redactor(kinds=kinds, locales=locales, exclude=exclude, style=style, key=key).redact(
        text
    )
