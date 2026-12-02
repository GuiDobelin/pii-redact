"""Check-digit algorithms used to confirm that a regex hit is a real identifier.

Every function takes the identifier with separators already removed and returns ``False``
(never raises) for input of the wrong length or alphabet.
"""

import ipaddress

# IBAN length per country (ISO 13616 registry). Countries not listed are accepted with any
# length from 15 to 34 as long as the mod-97 check passes.
IBAN_LENGTHS: dict[str, int] = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
    "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22,
    "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27,
    "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28,
    "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20,
    "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24,
    "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24,
    "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SC": 31,
    "SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25, "SV": 28, "TL": 23, "TN": 24,
    "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}  # fmt: skip

_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
_CNPJ_WEIGHTS = (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)


def _is_ascii_digits(value: str) -> bool:
    return value.isascii() and value.isdigit()


def luhn(number: str) -> bool:
    """Luhn (mod 10) check used by payment cards."""
    if not _is_ascii_digits(number):
        return False
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2 == 1:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def iban(value: str) -> bool:
    """ISO 13616 IBAN: known length for the country and mod-97 remainder of 1."""
    value = value.upper()
    if not (15 <= len(value) <= 34 and value.isascii() and value.isalnum()):
        return False
    country, check = value[:2], value[2:4]
    if not (country.isalpha() and check.isdigit()):
        return False
    expected = IBAN_LENGTHS.get(country)
    if expected is not None and len(value) != expected:
        return False
    rearranged = value[4:] + value[:4]
    digits = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(digits) % 97 == 1


def br_cpf(value: str) -> bool:
    """Brazilian CPF: 11 digits, two mod-11 check digits, not all digits equal."""
    if len(value) != 11 or not _is_ascii_digits(value) or len(set(value)) == 1:
        return False
    nums = [int(c) for c in value]
    for size in (9, 10):
        total = sum(n * w for n, w in zip(nums[:size], range(size + 1, 1, -1), strict=True))
        if (total * 10) % 11 % 10 != nums[size]:
            return False
    return True


def br_cnpj(value: str) -> bool:
    """Brazilian CNPJ, numeric or the alphanumeric format introduced in July 2026.

    The first 12 characters may be digits or uppercase letters (each worth ``ord(c) - 48``),
    the last two are numeric mod-11 check digits.
    """
    if len(value) != 14 or not value.isascii():
        return False
    base, check = value[:12], value[12:]
    if not check.isdigit() or not all(c.isdigit() or "A" <= c <= "Z" for c in base):
        return False
    if len(set(value)) == 1:
        return False
    nums = [ord(c) - 48 for c in value]
    for size, weights in ((12, _CNPJ_WEIGHTS), (13, (6, *_CNPJ_WEIGHTS))):
        remainder = sum(n * w for n, w in zip(nums[:size], weights, strict=True)) % 11
        if (0 if remainder < 2 else 11 - remainder) != nums[size]:
            return False
    return True


def pt_nif(value: str) -> bool:
    """Portuguese NIF (número de contribuinte): 9 digits, mod-11 check digit.

    The first digit must be one of the prefixes in use (1-3 people, 5-6 companies and public
    bodies, 8 sole traders, 9 other entities).
    """
    if len(value) != 9 or not _is_ascii_digits(value) or value[0] not in "1235689":
        return False
    total = sum(int(c) * w for c, w in zip(value[:8], range(9, 1, -1), strict=True))
    remainder = total % 11
    return (0 if remainder < 2 else 11 - remainder) == int(value[8])


def es_dni(value: str) -> bool:
    """Spanish DNI: 8 digits and a control letter."""
    value = value.upper()
    if len(value) != 9 or not _is_ascii_digits(value[:8]):
        return False
    return _DNI_LETTERS[int(value[:8]) % 23] == value[8]


def es_nie(value: str) -> bool:
    """Spanish NIE (foreigners): X/Y/Z, 7 digits and a control letter."""
    value = value.upper()
    if len(value) != 9 or value[0] not in "XYZ":
        return False
    return es_dni(str("XYZ".index(value[0])) + value[1:])


def de_tax_id(value: str) -> bool:
    """German Steuerliche Identifikationsnummer (IdNr): 11 digits, ISO 7064 MOD 11,10.

    The first digit is never 0, and in the first ten digits exactly one digit appears two or
    three times (three times never all in a row), so at least one digit is missing.
    """
    if len(value) != 11 or not _is_ascii_digits(value) or value[0] == "0":
        return False
    body = value[:10]
    counts = {d: body.count(d) for d in set(body)}
    repeated = [d for d, n in counts.items() if n > 1]
    if len(repeated) != 1 or counts[repeated[0]] > 3:
        return False
    if counts[repeated[0]] == 3 and repeated[0] * 3 in body:
        return False
    product = 10
    for ch in body:
        total = (int(ch) + product) % 10 or 10
        product = (total * 2) % 11
    check = 11 - product
    return (0 if check == 10 else check) == int(value[10])


def us_ssn(value: str) -> bool:
    """US Social Security Number: 9 digits without the never-issued area/group/serial values."""
    if len(value) != 9 or not _is_ascii_digits(value):
        return False
    area, group, serial = value[:3], value[3:5], value[5:]
    return area not in {"000", "666"} and area[0] != "9" and group != "00" and serial != "0000"


def uk_nino(value: str) -> bool:
    """UK National Insurance number: 2 letters, 6 digits, suffix A-D, with invalid prefixes."""
    value = value.upper()
    if len(value) != 9 or not value.isascii():
        return False
    prefix, digits, suffix = value[:2], value[2:8], value[8]
    if not (prefix.isalpha() and digits.isdigit() and suffix in "ABCD"):
        return False
    if prefix[0] in "DFIQUV" or prefix[1] in "DFIOQUV":
        return False
    return prefix not in {"BG", "GB", "KN", "NK", "NT", "TN", "ZZ"}


def ipv4(value: str) -> bool:
    """Dotted-quad IPv4 address without leading zeros."""
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True
