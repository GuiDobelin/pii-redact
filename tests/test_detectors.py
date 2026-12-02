import pytest

from pii_redact import DETECTORS, KINDS, find_pii, select


def kinds(text, **kw):
    return [(m.kind, m.value) for m in find_pii(text, select(**kw))]


@pytest.mark.parametrize(
    ("text", "kind", "value"),
    [
        ("mail ana.silva@example.com.br now", "email", "ana.silva@example.com.br"),
        ("cpf 529.982.247-25.", "br_cpf", "529.982.247-25"),
        ("cpf 52998224725", "br_cpf", "52998224725"),
        ("cnpj 11.222.333/0001-81", "br_cnpj", "11.222.333/0001-81"),
        ("cnpj 12.ABC.345/01DE-35", "br_cnpj", "12.ABC.345/01DE-35"),
        ("NIF 123 456 789", "pt_nif", "123 456 789"),
        ("DNI 12345678-Z", "es_dni", "12345678-Z"),
        ("NIE X-1234567-L", "es_nie", "X-1234567-L"),
        ("IdNr 86 095 742 719", "de_tax_id", "86 095 742 719"),
        ("SSN 123-45-6789", "us_ssn", "123-45-6789"),
        ("NINO AB 12 34 56 C", "uk_nino", "AB 12 34 56 C"),
        ("card 4111-1111-1111-1111", "card", "4111-1111-1111-1111"),
        ("amex 3782 822463 10005", "card", "3782 822463 10005"),
        ("IBAN DE89 3704 0044 0532 0130 00", "iban", "DE89 3704 0044 0532 0130 00"),
        ("from 10.0.0.12:", "ipv4", "10.0.0.12"),
        ("tel +55 11 91234-5678", "phone", "+55 11 91234-5678"),
        ("tel +49 (0)30 1234567", "phone", "+49 (0)30 1234567"),
        ("tel (11) 91234-5678", "phone", "(11) 91234-5678"),
        ("Tel. 030 1234567", "phone", "030 1234567"),
        ("ring 020 7946 0958", "phone", "020 7946 0958"),
        ("móvil 612 34 56 78", "phone", "612 34 56 78"),
        ("call (415) 555-2671", "phone", "(415) 555-2671"),
    ],
)
def test_detects(text, kind, value):
    assert kinds(text) == [(kind, value)]


@pytest.mark.parametrize(
    "text",
    [
        "date 2026-12-02 and 02/12/2026",
        "version 1.2.3 and price 1.234,56 EUR",
        "card 4111 1111 1111 1112",  # Luhn fails
        "card 4111 1111-1111 1111",  # mixed separators
        "cpf 529.982.247-26",
        "ref ABC52998224725",  # glued to letters
        "id 1.529.982.247-25",  # tail of a longer number
        "ip 999.1.1.1",
        "a..b@example.com and @example.com",
        "phone +1 2",  # too few digits
    ],
)
def test_ignores_non_pii(text):
    assert kinds(text) == []


def test_iban_does_not_swallow_following_word():
    found = kinds("IBAN DE89 3704 0044 0532 0130 00 BIC COBADEFFXXX")
    assert found == [("iban", "DE89 3704 0044 0532 0130 00")]


@pytest.mark.parametrize(
    "text", ["IBAN DE89 3704 0044 0532 0130 01", "IBAN DE89 3704 0044 0532 0130 001"]
)
def test_invalid_iban_is_not_labelled_iban(text):
    # Wrong check digits or a cut in the middle of a number. Digit runs inside may still be
    # redacted by other detectors: over-redaction is the safer failure for a privacy tool.
    assert "iban" not in {kind for kind, _ in kinds(text)}


def test_tie_goes_to_checksum_detector():
    # "912 345 678" style numbers are also valid Portuguese phone numbers.
    assert kinds("NIF 123 456 789") == [("pt_nif", "123 456 789")]


def test_longest_match_wins():
    # The IBAN contains digit runs that could be other identifiers.
    found = kinds("PT50 0002 0123 1234 5678 9015 4")
    assert found == [("iban", "PT50 0002 0123 1234 5678 9015 4")]


def test_offsets_point_into_original_text():
    text = "x 529.982.247-25 y ana@example.org"
    for m in find_pii(text):
        assert text[m.start : m.end] == m.value


def test_results_are_sorted_and_non_overlapping():
    text = " ".join(["4111111111111111 ana@example.org 192.168.0.1"] * 50)
    found = find_pii(text)
    assert len(found) == 150
    assert all(a.end <= b.start for a, b in zip(found, found[1:], strict=False))


def test_select_by_locale():
    assert {d.kind for d in select(locales=["de"])} == {
        "email",
        "iban",
        "card",
        "de_tax_id",
        "phone",
        "ipv4",
    }
    assert "br_cpf" not in kinds_of(select(locales="es"))
    assert kinds("CPF 529.982.247-25", locales=["de"]) == []


def test_select_by_kind_and_exclude():
    assert kinds_of(select(kinds=["email", "IBAN"])) == {"email", "iban"}
    assert "phone" not in kinds_of(select(exclude=["phone"]))


def test_select_rejects_unknown_names():
    with pytest.raises(ValueError, match="unknown kind"):
        select(kinds=["passport"])
    with pytest.raises(ValueError, match="unknown locale"):
        select(locales=["fr"])


def test_kinds_constant_matches_detectors():
    assert tuple(d.kind for d in DETECTORS) == KINDS


def kinds_of(detectors):
    return {d.kind for d in detectors}


def test_rejected_candidate_does_not_hide_a_valid_one():
    # The phone pattern first grabs too many groups; the real number must still be found.
    found = kinds("tel +55 11 91234-5678 529.982.247-25")
    assert found == [("phone", "+55 11 91234-5678"), ("br_cpf", "529.982.247-25")]


@pytest.mark.parametrize("email", ["joão@example.com", "müller@firma.de", "info@müller.de"])
def test_non_ascii_emails(email):
    assert kinds(f"write to {email}.") == [("email", email)]


def test_lowercase_iban():
    assert kinds("iban de89 3704 0044 0532 0130 00") == [("iban", "de89 3704 0044 0532 0130 00")]


def test_lowercase_nino_lookalike_is_ignored():
    assert kinds("me 12 34 56 a") == []


def test_non_ascii_digits_are_not_phone_numbers():
    assert kinds("+٥٥ ١١ ٩١٢٣٤-٥٦٧٨") == []
