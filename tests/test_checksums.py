import pytest

from pii_redact import checksums as c


@pytest.mark.parametrize(
    ("fn", "valid", "invalid"),
    [
        (c.luhn, ["4111111111111111", "378282246310005", "5555555555554444"], ["4111111111111112"]),
        (
            c.iban,
            [
                "DE89370400440532013000",
                "GB82WEST12345698765432",
                "PT50000201231234567890154",
                "ES9121000418450200051332",
                "BR1800360305000010009795493C1",
                "de89370400440532013000",
            ],
            ["DE89370400440532013001", "DE8937040044053201300", "1289370400440532013000"],
        ),
        (c.br_cpf, ["52998224725", "11144477735", "12345678909"], ["52998224726", "11111111111"]),
        (
            c.br_cnpj,
            ["11222333000181", "12ABC34501DE35"],
            ["11222333000182", "00000000000000", "12abc34501de35", "12ABC34501DEAB"],
        ),
        (c.pt_nif, ["123456789", "501964843"], ["123456780", "423456789", "12345678"]),
        (c.es_dni, ["12345678Z", "12345678z"], ["12345678A", "1234567Z"]),
        (c.es_nie, ["X1234567L", "Y1234567X", "Z1234567R"], ["X1234567A", "A1234567L"]),
        (
            c.de_tax_id,
            ["86095742719", "47036892816", "65929970489", "57549285017", "25768131411"],
            ["86095742710", "06095742719", "12345678903", "11123456789"],
        ),
        (
            c.us_ssn,
            ["123456789"],
            ["000456789", "666456789", "923456789", "123006789", "123450000"],
        ),
        (
            c.uk_nino,
            ["AB123456C", "ab123456d"],
            ["BG123456C", "DA123456C", "AB123456E", "AB12345C"],
        ),
        (c.ipv4, ["192.168.0.1", "8.8.8.8"], ["256.1.1.1", "01.2.3.4", "1.2.3"]),
    ],
)
def test_valid_and_invalid(fn, valid, invalid):
    for value in valid:
        assert fn(value), value
    for value in invalid:
        assert not fn(value), value


@pytest.mark.parametrize(
    "fn", [c.luhn, c.br_cpf, c.br_cnpj, c.pt_nif, c.de_tax_id, c.us_ssn, c.es_dni, c.iban]
)
def test_non_ascii_digits_are_rejected(fn):
    # Arabic-Indic digits pass str.isdigit() but are not identifiers.
    assert not fn("٥٢٩٩٨٢٢٤٧٢٥")


def test_de_tax_id_rejects_triple_in_a_row():
    # Same digit three times consecutively is not allowed even with a correct check digit.
    body = "1112345678"
    for check in "0123456789":
        assert not c.de_tax_id(body + check)
