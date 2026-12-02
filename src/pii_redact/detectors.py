"""Regex candidates plus validators for each kind of personal data."""

import bisect
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

from pii_redact import checksums

# Shared boundaries: a match must not be glued to letters/digits, and a number must not be
# the tail or head of a longer number written with separators (``1.123.456.789-09``).
_START = r"(?<!\w)(?<!\d[.,/-])"
_END = r"(?!\w)(?![.,/-]\d)"


@dataclass(frozen=True, slots=True)
class Match:
    """One piece of personal data found in a text.

    ``start``/``end`` are offsets into the original string, so ``text[start:end] == value``.
    """

    kind: str
    start: int
    end: int
    value: str


@dataclass(frozen=True, slots=True)
class Detector:
    """A kind of personal data: a candidate regex, a validator and the locales it belongs to.

    ``validate`` receives the regex match and returns the end offset of the real value
    (usually ``match.end()``), or ``None`` to reject the candidate.
    """

    kind: str
    pattern: re.Pattern[str]
    validate: Callable[[re.Match[str]], int | None]
    locales: frozenset[str]
    description: str

    def finditer(self, text: str) -> Iterator[Match]:
        pos = 0
        while (m := self.pattern.search(text, pos)) is not None:
            end = self.validate(m)
            if end is None:
                # A rejected candidate may hide a valid one that starts inside it
                # ("+55 11 91234-5678 529" is too long for a phone, "+55 11 ..." is not).
                pos = m.start() + 1
                continue
            yield Match(self.kind, m.start(), end, text[m.start() : end])
            pos = max(end, m.start() + 1)


def _alnum(value: str) -> str:
    return "".join(ch for ch in value if ch.isalnum())


def _check(fn: Callable[[str], bool]) -> Callable[[re.Match[str]], int | None]:
    """Validator that strips separators and runs a checksum on the whole match."""

    def validate(m: re.Match[str]) -> int | None:
        return m.end() if fn(_alnum(m.group())) else None

    return validate


def _validate_iban(m: re.Match[str]) -> int | None:
    # The pattern is greedy over 4-character groups, so it may swallow a following uppercase
    # word ("DE89 3704 0044 0532 0130 00 BIC"). Cut it to the country's IBAN length first.
    raw = m.group()
    expected = checksums.IBAN_LENGTHS.get(raw[:2].upper())
    if expected is None:
        return m.end() if checksums.iban(_alnum(raw)) else None
    count = 0
    for i, ch in enumerate(raw):
        if ch.isalnum():
            count += 1
            if count == expected:
                end = m.start() + i + 1
                rest = m.string[end : end + 1]
                if rest.isalnum():  # cut in the middle of a word or number
                    return None
                return end if checksums.iban(_alnum(raw[: i + 1])) else None
    return None


def _validate_card(m: re.Match[str]) -> int | None:
    raw = m.group()
    if len({ch for ch in raw if not ch.isdigit()}) > 1:  # mixed separators: "4111 1111-1111"
        return None
    digits = _alnum(raw)
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return None
    return m.end() if checksums.luhn(digits) else None


def _phone_ok(raw: str) -> bool:
    return (
        8 <= sum(ch.isdigit() for ch in raw) <= 15
        and raw.count("(") == raw.count(")")
        and not re.search(r"[ .()/-]{3,}|[.-]{2,}", raw)
    )


def _validate_phone(m: re.Match[str]) -> int | None:
    # The groups are greedy and may run into a following number; drop trailing
    # space-separated groups until what is left looks like one phone number.
    raw = m.group()
    while not _phone_ok(raw):
        cut = raw.rfind(" ")
        if cut <= 0:
            return None
        raw = raw[:cut].rstrip(" ")
    return m.start() + len(raw)


def _validate_email(m: re.Match[str]) -> int | None:
    local = m.group().split("@", 1)[0]
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return None
    return m.end()


def _validate_ipv4(m: re.Match[str]) -> int | None:
    return m.end() if checksums.ipv4(m.group()) else None


_PHONE = (
    # International: +CC followed by digit groups ("+55 11 91234-5678", "+49 (0)30 123456").
    r"\+\d{1,3}(?:[ .-]?\(?\d{1,5}\)?){2,6}"
    # Brazil national: "(11) 91234-5678", "(21) 2345-6789".
    r"|\(\d{2}\)\s?9?\d{4}-?\d{4}"
    # National trunk prefix 0 (DE, UK, ...): "030 1234567", "0151-12345678", "020 7946 0958".
    r"|0\d{1,4}[ /-]\d{3,8}(?:[ -]\d{2,5}){0,2}"
    # Spain/Portugal 9-digit numbers written in groups: "612 345 678", "912 34 56 78".
    r"|[6-9]\d{2} (?:\d{3} \d{3}|\d{2} \d{2} \d{2})"
    # North America: "(415) 555-2671", "415-555-2671".
    r"|\(\d{3}\) ?\d{3}-\d{4}|\d{3}-\d{3}-\d{4}"
)


def _compile(body: str, flags: int = 0, start: str = _START) -> re.Pattern[str]:
    # ``\d`` is Unicode-aware; identifiers only use ASCII digits.
    body = body.replace(r"\d", "[0-9]")
    return re.compile(start + "(?:" + body + ")" + _END, flags)


DETECTORS: tuple[Detector, ...] = (
    # Order is the tie-breaker when two detectors match the same span: checksum-validated
    # identifiers come first, then loosely validated formats.
    Detector(
        "email",
        re.compile(
            # Unicode letters are allowed in the local part and domain ("joão@müller.de").
            r"(?<![\w.%+-])[\w.%+-]+@[^\W_](?:[\w-]*[^\W_])?"
            r"(?:\.[^\W_](?:[\w-]*[^\W_])?)*\.[^\W\d_]{2,}(?![\w-])"
        ),
        _validate_email,
        frozenset({"en", "pt", "es", "de"}),
        "Email address",
    ),
    Detector(
        "iban",
        _compile(r"[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?", re.IGNORECASE),
        _validate_iban,
        frozenset({"en", "pt", "es", "de"}),
        "IBAN bank account number (mod-97 checked)",
    ),
    Detector(
        "card",
        _compile(
            # 13-19 digits in groups of 4, or the 4-6-5 Amex layout.
            r"[2-6]\d{3}(?:[ -]?\d{4}){2}[ -]?\d{1,4}(?:[ -]?\d{1,3})?"
            r"|3[47]\d{2}[ -]?\d{6}[ -]?\d{5}"
        ),
        _validate_card,
        frozenset({"en", "pt", "es", "de"}),
        "Payment card number (Luhn checked)",
    ),
    Detector(
        "br_cpf",
        _compile(r"\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11}"),
        _check(checksums.br_cpf),
        frozenset({"pt"}),
        "Brazilian CPF (check digits)",
    ),
    Detector(
        "br_cnpj",
        _compile(r"[0-9A-Z]{2}\.[0-9A-Z]{3}\.[0-9A-Z]{3}/[0-9A-Z]{4}-\d{2}|\d{14}"),
        _check(checksums.br_cnpj),
        frozenset({"pt"}),
        "Brazilian CNPJ, numeric or alphanumeric (check digits)",
    ),
    Detector(
        "pt_nif",
        _compile(r"\d{9}|\d{3} \d{3} \d{3}"),
        _check(checksums.pt_nif),
        frozenset({"pt"}),
        "Portuguese NIF tax number (check digit)",
    ),
    Detector(
        "es_dni",
        _compile(r"\d{8}-?[A-Za-z]"),
        _check(checksums.es_dni),
        frozenset({"es"}),
        "Spanish DNI (control letter)",
    ),
    Detector(
        "es_nie",
        _compile(r"[XYZxyz]-?\d{7}-?[A-Za-z]"),
        _check(checksums.es_nie),
        frozenset({"es"}),
        "Spanish NIE (control letter)",
    ),
    Detector(
        "de_tax_id",
        _compile(r"\d{11}|\d{2} \d{3} \d{3} \d{3}"),
        _check(checksums.de_tax_id),
        frozenset({"de"}),
        "German tax ID, Steuer-IdNr (ISO 7064 check digit)",
    ),
    Detector(
        "us_ssn",
        _compile(r"\d{3}-\d{2}-\d{4}"),
        _check(checksums.us_ssn),
        frozenset({"en"}),
        "US Social Security Number (dashed form)",
    ),
    Detector(
        "uk_nino",
        # Uppercase only: lowercase hits are mostly English words ("me 12 34 56 a").
        _compile(r"[A-Z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-D]"),
        _check(checksums.uk_nino),
        frozenset({"en"}),
        "UK National Insurance number",
    ),
    Detector(
        "phone",
        _compile(_PHONE, start=r"(?<![\w+])(?<!\d[.,/-])"),
        _validate_phone,
        frozenset({"en", "pt", "es", "de"}),
        "Phone number (international or common national formats)",
    ),
    Detector(
        "ipv4",
        _compile(r"\d{1,3}(?:\.\d{1,3}){3}"),
        _validate_ipv4,
        frozenset({"en", "pt", "es", "de"}),
        "IPv4 address",
    ),
)

KINDS: tuple[str, ...] = tuple(d.kind for d in DETECTORS)
LOCALES: tuple[str, ...] = ("en", "pt", "es", "de")


def select(
    kinds: Iterable[str] | None = None,
    locales: Iterable[str] | None = None,
    exclude: Iterable[str] = (),
) -> tuple[Detector, ...]:
    """Pick detectors by kind and/or locale. Unknown names raise ``ValueError``."""
    kind_set = _known(kinds, KINDS, "kind") if kinds is not None else set(KINDS)
    locale_set = _known(locales, LOCALES, "locale") if locales is not None else set(LOCALES)
    excluded = _known(exclude, KINDS, "kind")
    return tuple(
        d
        for d in DETECTORS
        if d.kind in kind_set and d.kind not in excluded and d.locales & locale_set
    )


def _known(names: Iterable[str], allowed: tuple[str, ...], what: str) -> set[str]:
    if isinstance(names, str):
        names = [names]
    result = {n.strip().lower() for n in names}
    unknown = sorted(result - set(allowed))
    if unknown:
        raise ValueError(
            f"unknown {what}(s): {', '.join(unknown)}; choose from {', '.join(allowed)}"
        )
    return result


def find_pii(text: str, detectors: Iterable[Detector] = DETECTORS) -> list[Match]:
    """Find non-overlapping personal data in ``text``, sorted by position.

    When matches overlap, the longest one wins; on equal length the detector listed first in
    ``DETECTORS`` wins (checksum-validated identifiers beat phone numbers).
    """
    order = {d.kind: i for i, d in enumerate(DETECTORS)}
    candidates = [m for d in detectors for m in d.finditer(text)]
    candidates.sort(key=lambda m: (m.start - m.end, order.get(m.kind, len(order)), m.start))
    # ``taken`` stays sorted and non-overlapping, so only the neighbours need checking.
    starts: list[int] = []
    taken: list[Match] = []
    for m in candidates:
        i = bisect.bisect_right(starts, m.start)
        if i > 0 and taken[i - 1].end > m.start:
            continue
        if i < len(taken) and taken[i].start < m.end:
            continue
        starts.insert(i, m.start)
        taken.insert(i, m)
    return taken
