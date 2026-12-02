# pii-redact

**Redact personal data (emails, phones, IBANs, tax IDs, cards) in EN/PT/ES/DE text with checksum validation**

[![CI](https://github.com/GuiDobelin/pii-redact/actions/workflows/ci.yml/badge.svg)](https://github.com/GuiDobelin/pii-redact/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Before support tickets, logs or documents go into an LLM, a search index or a shared dataset,
the personal data in them should come out. Regex-only scrubbers either miss formats or redact
every long number. `pii-redact` finds candidates with regexes and then **validates their check
digits** (IBAN mod-97, Luhn, CPF/CNPJ, NIF, DNI/NIE, Steuer-IdNr, ...), so order numbers,
dates and prices stay readable. It covers the identifiers you meet in English, Portuguese
(Brazil and Portugal), Spanish and German text, has no dependencies, and works on streams.

```text
$ pii-redact redact examples/support-ticket.txt
Ticket #48213 - payment failed
From: Ana Souza <[EMAIL]>, CPF [BR_CPF], tel. [PHONE]
Refund to IBAN [IBAN] (NIF [PT_NIF]).
Spanish office: DNI [ES_DNI], móvil [PHONE], [IBAN].
Berlin office: Steuer-IdNr [DE_TAX_ID], Tel. [PHONE].
Card on file [CARD], last login from [IPV4] on 2026-11-30.
Order 2026-11-30-0042, total 1.234,56 EUR, version 3.11.2.
```

## Install

```bash
pip install "git+https://github.com/GuiDobelin/pii-redact"
```

Python 3.11+, no runtime dependencies.

## What it detects

| Kind | Locales | Validation |
|---|---|---|
| `email` | all | Format (Unicode local parts and domains) |
| `iban` | all | Per-country length + ISO 13616 mod-97 |
| `card` | all | Luhn, 13–19 digits, consistent separators |
| `br_cpf` | pt | Two mod-11 check digits |
| `br_cnpj` | pt | Mod-11 check digits; also the alphanumeric CNPJ (July 2026) |
| `pt_nif` | pt | Mod-11 check digit and valid first digit |
| `es_dni`, `es_nie` | es | Control letter |
| `de_tax_id` | de | ISO 7064 MOD 11,10 + digit-repetition rule |
| `us_ssn` | en | Dashed form, never-issued ranges excluded |
| `uk_nino` | en | Valid prefixes and suffix letter (uppercase) |
| `phone` | all | International `+CC`, and common BR, DE/UK, ES/PT and US national formats |
| `ipv4` | all | Dotted quad, no leading zeros |

`pii-redact kinds` prints the same list.

## Usage

### CLI

Three commands: `redact`, `scan` and `kinds`. Inputs are files or stdin (`-` or nothing), read
as UTF-8; bytes that are not valid UTF-8 and line endings pass through unchanged.

**Redact.** Choose how values are replaced with `--style`:

```text
$ pii-redact redact --style mask -l pt examples/support-ticket.txt | head -3
Ticket #48213 - payment failed
From: Ana Souza <***.*****@*******.***.**>, CPF ***.***.***-**, tel. (**) *****-****
Refund to IBAN **** **** **** **** **** **** * (NIF *** *** ***).

$ export PII_REDACT_KEY=change-me   # keep the real key in a secret store
$ pii-redact redact --style hash --only email,br_cpf,iban examples/support-ticket.txt | head -3
Ticket #48213 - payment failed
From: Ana Souza <[EMAIL:b079f830ac7c]>, CPF [BR_CPF:c524cb87094a], tel. (11) 91234-5678
Refund to IBAN [IBAN:9f9f14a606c2] (NIF 123 456 789).
```

- `label` (default) replaces with the kind, `[EMAIL]`.
- `mask` replaces letters and digits with `*` and keeps the layout.
- `hash` gives a keyed pseudonym (HMAC-SHA256). The same person gets the same pseudonym in
  every file, also when the value is written differently (`529.982.247-25` and `52998224725`,
  `Ana@Example.org` and `ana@example.org`), so you can still count and join. The key comes
  from an environment variable (`--key-env`, default `PII_REDACT_KEY`) and is required:
  an unkeyed hash of an 11-digit number can be reversed by trying every number. Under the
  GDPR this is pseudonymisation, not anonymisation, as long as the key exists.

Filter with `-l/--locale pt,es`, `--only email,iban` and `--exclude phone`. Write to a file
with `-o out.txt`; the file is replaced atomically, so `-o` may be the input file itself and an
error never leaves a half-written file. Text is processed line by line, so it also works on
streams:

```bash
tail -f app.log | pii-redact redact --exclude ipv4 >> app.redacted.log
```

**Scan.** Report where personal data is, without printing it, and fail if there is any. Handy
in CI or a pre-commit hook for fixtures and sample data:

```text
$ pii-redact scan examples/support-ticket.txt
support-ticket.txt:2:18: email
support-ticket.txt:2:49: br_cpf
support-ticket.txt:2:70: phone
support-ticket.txt:3:16: iban
support-ticket.txt:3:53: pt_nif
support-ticket.txt:4:21: es_dni
support-ticket.txt:4:38: phone
support-ticket.txt:4:51: iban
support-ticket.txt:5:28: de_tax_id
support-ticket.txt:5:49: phone
support-ticket.txt:6:14: card
support-ticket.txt:6:51: ipv4
12 findings
$ echo $?
1
```

`--json` prints one object per finding (`file`, `line`, `column`, `kind`, `length`), and
`--show-values` adds the matched value. Exit status: 0 nothing found, 1 found, 2 error.

### Python

```python
from pii_redact import Redactor, find_pii, redact

print(redact("Contact ana@example.org or +55 11 91234-5678."))
# Contact [EMAIL] or [PHONE].

for m in find_pii("CPF 529.982.247-25, CNPJ 12.ABC.345/01DE-35"):
    print(m)
# Match(kind='br_cpf', start=4, end=18, value='529.982.247-25')
# Match(kind='br_cnpj', start=25, end=43, value='12.ABC.345/01DE-35')

r = Redactor(locales=["de", "es"], style="hash", key=b"from-a-secret-store")
print(r.redact("IdNr 86095742719 / 86 095 742 719"))
# IdNr [DE_TAX_ID:21f5e6472f1e] / [DE_TAX_ID:21f5e6472f1e]
```

`Redactor.redact_with_matches(text)` returns the redacted text and the `Match` list, and
`select(kinds=..., locales=..., exclude=...)` gives the detectors to pass to `find_pii`.

### How matches are chosen

Every detector proposes candidates; a candidate only counts if its validator accepts it. When
candidates overlap, the longest wins, and on a tie the checksum-validated kind beats `phone`
(so `123 456 789` with a valid NIF is a `pt_nif`). Matches never start or end inside a word
or a longer number (`ABC52998224725`, `1.529.982.247-25`).

## Limitations

- It finds **structured** identifiers. Names, street addresses and free-text health data need
  an NER model (for example spaCy or Presidio) on top.
- A checksum only rules out about 90–99% of random numbers. A 9- or 11-digit number that
  happens to have a valid check digit is redacted; use `--only`/`-l` to narrow the kinds.
- Phone numbers have no checksum. Only the formats listed above are found, and an
  international number followed by another number (`+49 30 1234567 2026`) may absorb it;
  over-redaction is the safer failure.
- Values split across lines are not found, because input is processed line by line.

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
```

All identifiers in the tests and examples are public test numbers, not real people.

## Ecosystem

Part of a set of small tools around [citerag](https://github.com/GuiDobelin/citerag), a self-hostable
RAG API that answers questions about your documents with verifiable citations. `pii-redact` is
the building block for removing personal data before ingestion.

## License

[MIT](LICENSE)
