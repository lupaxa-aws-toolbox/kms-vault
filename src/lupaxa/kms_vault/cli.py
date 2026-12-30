"""Argument parsing and exit codes for kms-vault."""

from __future__ import annotations

import argparse
import contextlib
import io
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import BinaryIO, NoReturn, cast

from .errors import VaultError
from .files import check_output, read_input, write_output
from .keys import list_keys
from .vault import MAX_ENCODED, MAX_PLAINTEXT, create_client, decrypt, encrypt
from .version import __version__


class _UsageError(Exception):
    """Invalid command-line arguments."""


class _ArgumentParser(argparse.ArgumentParser):
    """Argument parser that reports usage errors as kms-vault errors."""

    def error(self, message: str) -> NoReturn:
        """Print a usage error and exit with status 2."""
        self.print_usage(sys.stderr)
        self.exit(2, f"kms-vault: error: {message}\n")


def main() -> None:
    """Run the kms-vault command."""
    raise SystemExit(run())


def run(argv: Sequence[str] | None = None) -> int:
    """Parse arguments, run the selected command, and return the process status."""
    try:
        args = _parse_args(argv)
        if args.command == "list":
            return _run_list(args)
        if args.command == "encrypt":
            return _run_encrypt(args)
        return _run_decrypt(args)
    except SystemExit as error:
        code = _exit_code(error)
        if code == 0:
            try:
                _flush_stdout(strict=True)
            except VaultError as flush_error:
                _report_error(str(flush_error))
                return 1
        return code
    except _UsageError as error:
        _report_error(str(error))
        return 2
    except VaultError as error:
        _flush_stdout()
        _report_error(str(error))
        return 1
    except OSError as error:
        _redirect_stdout_to_devnull()
        _report_error(_os_message(error))
        return 1


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = _ArgumentParser(prog="kms-vault", description="List usable AWS KMS keys and encrypt or decrypt data with KMS.")
    parser.add_argument("--version", action="version", version=f"kms-vault {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser("list", help="List usable KMS aliases")
    _add_aws_options(list_parser)

    encrypt_parser = subparsers.add_parser("encrypt", help="Encrypt a file or stdin")
    encrypt_parser.add_argument("input", help="Input file, or - for stdin")
    encrypt_parser.add_argument("-k", "--key", required=True, help="KMS key ID, alias, or ARN")
    _add_crypto_options(encrypt_parser)

    decrypt_parser = subparsers.add_parser("decrypt", help="Decrypt a file or stdin")
    decrypt_parser.add_argument("input", help="Input file, or - for stdin")
    decrypt_parser.add_argument("-k", "--key", help="Optional KMS key ID, alias, or ARN")
    _add_crypto_options(decrypt_parser)

    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command in {"encrypt", "decrypt"}:
        if args.force and args.output is None:
            raise _UsageError("--force requires --output")
        args.context_map = _parse_context(args.context)
    return args


def _add_aws_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--profile", help="AWS profile name")
    parser.add_argument("--region", help="AWS region name")


def _add_crypto_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-o", "--output", help="Output file; omit to write stdout")
    parser.add_argument("--force", action="store_true", help="Overwrite an existing output file")
    parser.add_argument("--context", action="append", default=[], metavar="NAME=VALUE", help="Encryption context pair; repeat for more")
    _add_aws_options(parser)


def _parse_context(pairs: Sequence[str]) -> dict[str, str]:
    context: dict[str, str] = {}
    for pair in pairs:
        if "=" not in pair:
            raise _UsageError("context must be NAME=VALUE")
        name, value = pair.split("=", 1)
        if name == "":
            raise _UsageError("context name must be non-empty")
        if name in context:
            raise _UsageError(f"duplicate context name: {name}")
        context[name] = value
    return context


def _run_list(args: argparse.Namespace) -> int:
    _require_stdout()
    client = create_client(args.profile, args.region)
    listing = list_keys(client)
    for warning in listing.warnings:
        print(warning, file=sys.stderr)
    if not listing.keys:
        print("No usable keys found.", file=sys.stderr)
        return 0
    for key in listing.keys:
        alias = key.alias or key.key_id
        _print_stdout(f"{alias}\t{key.key_id}")
    _flush_stdout(strict=True)
    return 0


def _run_encrypt(args: argparse.Namespace) -> int:
    output = Path(args.output) if args.output is not None else None
    if output is not None:
        check_output(args.input, output, force=args.force)
    else:
        _stdout_buffer()
    plaintext = read_input(args.input, MAX_PLAINTEXT, _stdin_for(args.input))
    client = create_client(args.profile, args.region)
    encoded = encrypt(client, plaintext, args.key, args.context_map or None)
    _emit(encoded, output, force=args.force)
    return 0


def _run_decrypt(args: argparse.Namespace) -> int:
    output = Path(args.output) if args.output is not None else None
    if output is not None:
        check_output(args.input, output, force=args.force)
    else:
        _stdout_buffer()
    encoded = read_input(args.input, MAX_ENCODED, _stdin_for(args.input))
    client = create_client(args.profile, args.region)
    plaintext = decrypt(client, encoded, args.key, args.context_map or None)
    _emit(plaintext, output, force=args.force)
    return 0


def _emit(data: bytes, output: Path | None, *, force: bool) -> None:
    if output is None:
        stdout = _stdout_buffer()
        try:
            stdout.write(data)
            stdout.flush()
        except (OSError, ValueError, AttributeError) as error:
            _redirect_stdout_to_devnull()
            raise VaultError(_stdout_error_message(error)) from error
        return
    write_output(output, data, force=force)
    print(f"Wrote {output}", file=sys.stderr)


def _stdin_for(source: str) -> BinaryIO:
    if source != "-":
        return io.BytesIO()
    stdin = sys.stdin
    if stdin is None:
        raise VaultError("stdin is closed")
    buffer = getattr(stdin, "buffer", None)
    if buffer is None:
        raise VaultError("stdin is closed")
    return cast(BinaryIO, buffer)


def _stdout_buffer() -> BinaryIO:
    stdout = sys.stdout
    if stdout is None or getattr(stdout, "closed", False):
        raise VaultError("stdout is closed")
    buffer = getattr(stdout, "buffer", None)
    if buffer is None or getattr(buffer, "closed", False):
        raise VaultError("stdout is closed")
    return cast(BinaryIO, buffer)


def _require_stdout() -> None:
    stdout = sys.stdout
    if stdout is None or getattr(stdout, "closed", False):
        raise VaultError("stdout is closed")


def _print_stdout(message: str) -> None:
    try:
        print(message)
    except (OSError, ValueError, AttributeError) as error:
        _redirect_stdout_to_devnull()
        raise VaultError(_stdout_error_message(error)) from error


def _flush_stdout(*, strict: bool = False) -> None:
    stdout = sys.stdout
    if stdout is None:
        if strict:
            raise VaultError("stdout is closed")
        return
    try:
        stdout.flush()
    except (OSError, ValueError, AttributeError) as error:
        _redirect_stdout_to_devnull()
        if strict:
            raise VaultError(_stdout_error_message(error)) from error


def _redirect_stdout_to_devnull() -> None:
    # Best effort: the original stdout error is reported either way.
    with contextlib.suppress(OSError):
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, 1)
        finally:
            os.close(devnull)


def _report_error(message: str) -> None:
    print(f"kms-vault: error: {message}", file=sys.stderr)


def _stdout_error_message(error: BaseException) -> str:
    detail = str(error).strip()
    if detail:
        return f"cannot write stdout: {detail}"
    return "cannot write stdout"


def _exit_code(error: SystemExit) -> int:
    code = error.code
    if code is None:
        return 0
    if isinstance(code, int):
        return code
    return 1


def _os_message(error: OSError) -> str:
    detail = error.strerror or str(error).strip()
    return detail or "I/O error"
