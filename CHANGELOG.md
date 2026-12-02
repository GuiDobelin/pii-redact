# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-02

### Added

- Detectors for email, IBAN, payment cards, Brazilian CPF and CNPJ (including the
  alphanumeric CNPJ), Portuguese NIF, Spanish DNI/NIE, German Steuer-IdNr, US SSN, UK NINO,
  phone numbers and IPv4, with check-digit validation where the identifier has one.
- `find_pii` with overlap resolution, and `select` by kind, locale (`en`, `pt`, `es`, `de`)
  or exclusion.
- `Redactor` and `redact` with `label`, `mask` and keyed `hash` (HMAC-SHA256) styles; hashes
  are computed on a normalized value, so differently formatted copies get the same pseudonym.
- `pii-redact` CLI: `redact` (stdin/files, streaming, atomic `-o`), `scan` (positions without
  values, `--json`, exit 1 when something is found) and `kinds`.
