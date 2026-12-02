import pytest

from pii_redact import Redactor, redact

TEXT = "Ana <ana@example.org>, CPF 529.982.247-25, IBAN DE89 3704 0044 0532 0130 00."


def test_label_style():
    assert redact(TEXT) == "Ana <[EMAIL]>, CPF [BR_CPF], IBAN [IBAN]."


def test_mask_style_keeps_separators():
    out = redact("CPF 529.982.247-25", style="mask")
    assert out == "CPF ***.***.***-**"


def test_hash_style_is_stable_across_formatting():
    r = Redactor(style="hash", key="secret")
    a = r.redact("CPF 529.982.247-25")
    b = r.redact("cpf 52998224725")
    assert a.split()[-1] == b.split()[-1]
    assert a.startswith("CPF [BR_CPF:") and len(a.split(":")[-1]) == 13  # 12 hex + "]"


def test_hash_style_email_case_insensitive_and_key_dependent():
    r1 = Redactor(style="hash", key=b"k1")
    r2 = Redactor(style="hash", key=b"k2")
    assert r1.redact("Ana@Example.org") == r1.redact("ana@example.org")
    assert r1.redact("ana@example.org") != r2.redact("ana@example.org")


def test_hash_style_requires_key():
    with pytest.raises(ValueError, match="secret key"):
        Redactor(style="hash")
    with pytest.raises(ValueError, match="secret key"):
        Redactor(style="hash", key="")


def test_invalid_options():
    with pytest.raises(ValueError, match="unknown style"):
        Redactor(style="blur")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="hash_length"):
        Redactor(style="hash", key="k", hash_length=4)


def test_redact_with_matches_returns_what_was_replaced():
    out, matches = Redactor().redact_with_matches(TEXT)
    assert [m.kind for m in matches] == ["email", "br_cpf", "iban"]
    assert "529.982.247-25" not in out


def test_text_without_pii_is_unchanged():
    assert redact("nothing to see here, 42 apples") == "nothing to see here, 42 apples"
    assert redact("") == ""


def test_locale_filter_in_redact():
    assert redact("DNI 12345678Z", locales=["pt"]) == "DNI 12345678Z"
    assert redact("DNI 12345678Z", locales=["es"]) == "DNI [ES_DNI]"
