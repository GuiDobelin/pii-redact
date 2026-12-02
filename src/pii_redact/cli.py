"""Command line interface: ``pii-redact redact``, ``scan`` and ``kinds``."""

import argparse
import contextlib
import errno
import json
import os
import shutil
import sys
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import TextIO

from pii_redact import __version__
from pii_redact.detectors import DETECTORS, KINDS, LOCALES
from pii_redact.redact import STYLES, Redactor, Style

DEFAULT_KEY_ENV = "PII_REDACT_KEY"
# Undecodable bytes survive the round trip instead of crashing or being replaced.
ENCODING = {"encoding": "utf-8", "errors": "surrogateescape"}


class CliError(Exception):
    """A user error reported as one line on stderr with exit code 2."""


def _csv(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pii-redact",
        description="Redact personal data in EN/PT/ES/DE text with checksum validation.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "files", nargs="*", metavar="FILE", help="Input files; '-' or none reads stdin."
    )
    common.add_argument(
        "-l",
        "--locale",
        type=_csv,
        action="extend",
        help=f"Only kinds for these locales, comma separated ({', '.join(LOCALES)}).",
    )
    common.add_argument(
        "--only", type=_csv, action="extend", metavar="KINDS", help="Only these kinds."
    )
    common.add_argument(
        "--exclude", type=_csv, action="extend", default=[], metavar="KINDS", help="Skip kinds."
    )

    red = sub.add_parser(
        "redact",
        parents=[common],
        help="Write the input with personal data replaced.",
        description="Write the input with personal data replaced. Text is processed line by "
        "line, so it works on streams (tail -f app.log | pii-redact redact).",
    )
    red.add_argument("--style", choices=STYLES, default="label", help="Default: label.")
    red.add_argument(
        "--key-env",
        default=DEFAULT_KEY_ENV,
        metavar="VAR",
        help=f"Environment variable with the secret for --style hash (default {DEFAULT_KEY_ENV}).",
    )
    red.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Write to this file (atomically; it may be the input file) instead of stdout.",
    )

    scan = sub.add_parser(
        "scan",
        parents=[common],
        help="Report where personal data is; exit 1 if any is found.",
        description="Report personal data as FILE:LINE:COLUMN: KIND. Values are not printed "
        "unless --show-values is given. Exit status: 0 nothing found, 1 found, 2 error.",
    )
    scan.add_argument("--json", action="store_true", help="One JSON object per finding.")
    scan.add_argument("--show-values", action="store_true", help="Also print matched values.")

    sub.add_parser("kinds", help="List the kinds of personal data and their locales.")
    return parser


def _redactor(args: argparse.Namespace, style: Style = "label", key: str | None = None) -> Redactor:
    try:
        return Redactor(
            kinds=args.only, locales=args.locale, exclude=args.exclude, style=style, key=key
        )
    except ValueError as exc:
        raise CliError(str(exc)) from None


def _inputs(files: list[str]) -> list[str]:
    return files or ["-"]


def _std(stream: TextIO) -> TextIO:
    """Use UTF-8 with surrogateescape and no newline translation on stdin/stdout."""
    reconfigure = getattr(stream, "reconfigure", None)
    if reconfigure is not None:
        reconfigure(**ENCODING, newline="")
    return stream


@contextlib.contextmanager
def _open_text(name: str) -> Iterator[TextIO]:
    if name == "-":
        yield _std(sys.stdin)
        return
    try:
        handle = open(name, **ENCODING, newline="")  # noqa: SIM115 - closed below
    except OSError as exc:
        raise CliError(f"{name}: {exc.strerror or exc}") from None
    with handle:
        yield handle


def cmd_redact(args: argparse.Namespace) -> int:
    key: str | None = None
    if args.style == "hash":
        key = os.environ.get(args.key_env)
        if not key:
            raise CliError(f"--style hash needs a secret in the ${args.key_env} variable")
    redactor = _redactor(args, style=args.style, key=key)
    names = _inputs(args.files)
    if names.count("-") > 1:
        raise CliError("stdin ('-') can only be read once")

    if args.output is None:
        out = _std(sys.stdout)
        _redact_all(redactor, names, out, flush=True)
        out.flush()
        return 0

    # Write through symlinks: replacing the link itself would leave the real file unredacted.
    target = Path(os.path.realpath(args.output))
    try:
        _write_atomic(target, lambda out: _redact_all(redactor, names, out, flush=False))
    except OSError as exc:
        raise CliError(f"{exc.filename or target}: {exc.strerror or exc}") from None
    return 0


def _write_atomic(target: Path, write: Callable[[TextIO], None]) -> None:
    """Write to a temp file next to ``target`` and move it into place only on success."""
    if target.is_dir():
        raise IsADirectoryError(errno.EISDIR, "Is a directory", str(target))
    fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    try:
        with open(fd, "w", **ENCODING, newline="") as out:
            write(out)
        if target.exists():
            shutil.copymode(target, tmp)
        else:
            umask = os.umask(0)
            os.umask(umask)
            os.chmod(tmp, 0o666 & ~umask)
        os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _redact_all(redactor: Redactor, names: list[str], out: TextIO, *, flush: bool) -> None:
    for name in names:
        with _open_text(name) as handle:
            for line in handle:
                out.write(redactor.redact(line))
                if flush and name == "-":
                    out.flush()


def cmd_scan(args: argparse.Namespace) -> int:
    redactor = _redactor(args)
    found = 0
    errors = 0
    out = _std(sys.stdout)
    for name in _inputs(args.files):
        label = "<stdin>" if name == "-" else name
        # Undecodable bytes in a file name would make the JSON output invalid UTF-8.
        json_label = label.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
        try:
            with _open_text(name) as handle:
                for lineno, line in enumerate(handle, 1):
                    for m in redactor.find(line):
                        found += 1
                        if args.json:
                            record = {
                                "file": json_label,
                                "line": lineno,
                                "column": m.start + 1,
                                "kind": m.kind,
                                "length": m.end - m.start,
                            }
                            if args.show_values:
                                record["value"] = m.value
                            out.write(json.dumps(record, ensure_ascii=False) + "\n")
                        else:
                            value = f" {m.value}" if args.show_values else ""
                            out.write(f"{label}:{lineno}:{m.start + 1}: {m.kind}{value}\n")
        except CliError as exc:
            print(f"pii-redact: {exc}", file=sys.stderr)
            errors += 1
        except OSError as exc:
            print(f"pii-redact: {label}: {exc.strerror or exc}", file=sys.stderr)
            errors += 1
    if not args.json:
        out.flush()
        print(
            f"{found} finding{'' if found == 1 else 's'}",
            file=sys.stderr,
        )
    if errors:
        return 2
    return 1 if found else 0


def cmd_kinds(_args: argparse.Namespace) -> int:
    width = max(len(k) for k in KINDS)
    for d in DETECTORS:
        locales = ",".join(loc for loc in LOCALES if loc in d.locales)
        print(f"{d.kind:<{width}}  {locales:<11}  {d.description}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    command = {"redact": cmd_redact, "scan": cmd_scan, "kinds": cmd_kinds}[args.command]
    try:
        return command(args)
    except CliError as exc:
        print(f"pii-redact: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        # The reader (e.g. `| head`) is gone, which is not an error. Point stdout at devnull
        # so the flush at interpreter exit does not complain again.
        with contextlib.suppress(OSError, ValueError, AttributeError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
