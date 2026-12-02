import io
import json
import os
import stat
from pathlib import Path

import pytest

from pii_redact import __version__
from pii_redact.cli import main

SAMPLE = (
    "Ana <ana@example.org>, CPF 529.982.247-25\nnothing here\nIBAN DE89 3704 0044 0532 0130 00\n"
)


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "in.txt"
    path.write_text(SAMPLE, encoding="utf-8")
    return path


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_command_is_required(capsys):
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2


def test_redact_file_to_stdout(sample, capsys):
    assert main(["redact", str(sample)]) == 0
    assert capsys.readouterr().out == ("Ana <[EMAIL]>, CPF [BR_CPF]\nnothing here\nIBAN [IBAN]\n")


def test_redact_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("tel +49 30 1234567\n"))
    assert main(["redact"]) == 0
    assert capsys.readouterr().out == "tel [PHONE]\n"


def test_redact_keeps_line_endings_and_undecodable_bytes(tmp_path):
    src = tmp_path / "crlf.txt"
    src.write_bytes(b"a@example.org\r\n\xff caf\xc3\xa9\r\n")
    dest = tmp_path / "out.txt"
    assert main(["redact", str(src), "-o", str(dest)]) == 0
    assert dest.read_bytes() == b"[EMAIL]\r\n\xff caf\xc3\xa9\r\n"


def test_redact_output_in_place_keeps_mode(sample):
    os.chmod(sample, 0o640)
    assert main(["redact", str(sample), "-o", str(sample), "--style", "mask"]) == 0
    assert "***.***.***-**" in sample.read_text(encoding="utf-8")
    assert stat.S_IMODE(sample.stat().st_mode) == 0o640
    assert [p.name for p in sample.parent.iterdir()] == ["in.txt"]  # no temp file left


def test_redact_output_not_written_on_error(tmp_path, capsys):
    dest = tmp_path / "out.txt"
    dest.write_text("keep", encoding="utf-8")
    assert main(["redact", str(tmp_path / "missing.txt"), "-o", str(dest)]) == 2
    assert dest.read_text(encoding="utf-8") == "keep"
    assert "missing.txt" in capsys.readouterr().err
    assert [p.name for p in tmp_path.iterdir()] == ["out.txt"]


def test_redact_hash_reads_key_from_env(sample, monkeypatch, capsys):
    monkeypatch.setenv("MY_KEY", "s3cret")
    assert main(["redact", str(sample), "--style", "hash", "--key-env", "MY_KEY"]) == 0
    out = capsys.readouterr().out
    assert "[EMAIL:" in out and "ana@example.org" not in out


def test_redact_hash_without_key_fails(sample, monkeypatch, capsys):
    monkeypatch.delenv("PII_REDACT_KEY", raising=False)
    assert main(["redact", str(sample), "--style", "hash"]) == 2
    assert "PII_REDACT_KEY" in capsys.readouterr().err


def test_filters(sample, capsys):
    assert main(["redact", str(sample), "--only", "email,iban", "--exclude", "iban"]) == 0
    out = capsys.readouterr().out
    assert "[EMAIL]" in out and "529.982.247-25" in out and "DE89" in out
    assert main(["redact", str(sample), "-l", "de"]) == 0
    assert "529.982.247-25" in capsys.readouterr().out


def test_unknown_kind_is_a_usage_error(sample, capsys):
    assert main(["scan", str(sample), "--only", "passport"]) == 2
    assert "unknown kind" in capsys.readouterr().err


def test_stdin_only_once(capsys):
    assert main(["redact", "-", "-"]) == 2


def test_scan_reports_positions_without_values(sample, capsys):
    assert main(["scan", str(sample)]) == 1
    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    assert lines == [f"{sample}:1:6: email", f"{sample}:1:28: br_cpf", f"{sample}:3:6: iban"]
    assert "ana@example.org" not in captured.out
    assert captured.err.strip() == "3 findings"


def test_scan_json_with_values(sample, capsys):
    assert main(["scan", str(sample), "--json", "--show-values"]) == 1
    records = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert records[0] == {
        "file": str(sample),
        "line": 1,
        "column": 6,
        "kind": "email",
        "length": 15,
        "value": "ana@example.org",
    }


def test_scan_clean_input_exits_zero(tmp_path, capsys):
    clean = tmp_path / "clean.txt"
    clean.write_text("nothing here\n", encoding="utf-8")
    assert main(["scan", str(clean)]) == 0
    assert capsys.readouterr().err.strip() == "0 findings"


def test_scan_missing_file_continues_and_exits_two(sample, tmp_path, capsys):
    assert main(["scan", str(tmp_path / "nope.txt"), str(sample)]) == 2
    captured = capsys.readouterr()
    assert "nope.txt" in captured.err
    assert "email" in captured.out


def test_kinds_lists_every_detector(capsys):
    assert main(["kinds"]) == 0
    out = capsys.readouterr().out
    assert "br_cpf" in out and "de_tax_id" in out and len(out.splitlines()) == 13


def test_readme_example_matches_real_output(capsys):
    root = Path(__file__).resolve().parent.parent
    readme = (root / "README.md").read_text(encoding="utf-8")
    shown = readme.split("$ pii-redact redact examples/support-ticket.txt\n", 1)[1]
    shown = shown.split("```", 1)[0]
    assert main(["redact", str(root / "examples" / "support-ticket.txt")]) == 0
    assert capsys.readouterr().out == shown


@pytest.mark.parametrize("dest", ["missing/out.txt", "."])
def test_bad_output_path_is_a_clean_error(sample, tmp_path, monkeypatch, capsys, dest):
    monkeypatch.chdir(tmp_path)
    assert main(["redact", str(sample), "-o", dest]) == 2
    err = capsys.readouterr().err
    assert err.startswith("pii-redact: ") and "Traceback" not in err
    assert sorted(p.name for p in tmp_path.iterdir()) == ["in.txt"]


def test_output_writes_through_symlink(sample, tmp_path):
    link = tmp_path / "link.txt"
    link.symlink_to(sample)
    assert main(["redact", str(link), "-o", str(link)]) == 0
    assert link.is_symlink()
    assert "[EMAIL]" in sample.read_text(encoding="utf-8")


def test_scan_read_error_is_reported_per_file(sample, tmp_path, capsys):
    assert main(["scan", str(tmp_path), str(sample)]) == 2
    captured = capsys.readouterr()
    assert str(tmp_path) in captured.err
    assert "email" in captured.out


def test_scan_json_with_undecodable_file_name(tmp_path, capsys):
    name = os.fsdecode(b"caf\xe9.txt")
    try:
        (tmp_path / name).write_text("a@example.org\n", encoding="utf-8")
    except (OSError, UnicodeEncodeError):
        pytest.skip("file system does not allow undecodable names")
    assert main(["scan", "--json", str(tmp_path / name)]) == 1
    line = capsys.readouterr().out.strip()
    assert json.loads(line)["file"].endswith("caf�.txt")
    line.encode("utf-8")  # no lone surrogates left
