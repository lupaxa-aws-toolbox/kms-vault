"""Bounded input reads and atomic output writes."""

from __future__ import annotations

import contextlib
import errno
import os
import stat
import tempfile
from pathlib import Path
from typing import BinaryIO

from .errors import VaultError

_READ_CHUNK = 1024 * 1024
_LINK_UNSUPPORTED = frozenset(
    code
    for code in (
        errno.EPERM,
        errno.ENOTSUP,
        getattr(errno, "EOPNOTSUPP", errno.ENOTSUP),
        errno.EXDEV,
        errno.EMLINK,
        errno.ENOSYS,
    )
)


def read_input(source: str, limit: int, stdin: BinaryIO) -> bytes:
    """Read at most ``limit`` bytes from a regular file or stdin."""
    if source == "-":
        return _read_limited(stdin, limit)
    path = Path(source)
    try:
        info = path.stat()
    except OSError as error:
        raise VaultError(_os_message(error, f"cannot read {source}")) from error
    if not stat.S_ISREG(info.st_mode):
        raise VaultError(f"input is not a regular file: {source}")
    try:
        with path.open("rb") as handle:
            return _read_limited(handle, limit)
    except OSError as error:
        raise VaultError(_os_message(error, f"cannot read {source}")) from error


def check_output(source: str, output: Path, *, force: bool) -> None:
    """Reject an unsafe output path before any KMS call."""
    parent = output.parent
    try:
        parent_info = parent.stat()
    except OSError as error:
        raise VaultError(_os_message(error, f"output parent directory does not exist: {parent}")) from error
    if not stat.S_ISDIR(parent_info.st_mode):
        raise VaultError(f"output parent directory does not exist: {parent}")
    try:
        info = output.lstat()
    except FileNotFoundError:
        return
    except OSError as error:
        raise VaultError(_os_message(error, f"cannot inspect output {output}")) from error
    if stat.S_ISLNK(info.st_mode):
        raise VaultError(f"output must not be a symlink: {output}")
    if not stat.S_ISREG(info.st_mode):
        raise VaultError(f"output is not a regular file: {output}")
    if source != "-":
        _reject_same_file(source, output)
    if not force:
        raise VaultError(f"output exists (use --force to overwrite): {output}")


def write_output(output: Path, data: bytes, *, force: bool) -> None:
    """Write data to a temporary owner-only file and move it into place."""
    fd = -1
    tmp_name: str | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".kms-vault-", dir=output.parent)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if force:
            os.replace(tmp_name, output)
            tmp_name = None
            return
        try:
            os.link(tmp_name, output)
        except OSError as error:
            if error.errno == errno.EEXIST or output.exists():
                raise VaultError(f"output exists (use --force to overwrite): {output}") from error
            if error.errno in _LINK_UNSUPPORTED:
                raise VaultError(f"cannot create output {output}: hard links are not supported; use --force") from error
            raise VaultError(_os_message(error, f"cannot write {output}")) from error
        os.unlink(tmp_name)
        tmp_name = None
    except VaultError:
        raise
    except OSError as error:
        raise VaultError(_os_message(error, f"cannot write {output}")) from error
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_name is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)


def _read_limited(handle: BinaryIO, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    try:
        while total <= limit:
            chunk = handle.read(min(_READ_CHUNK, limit + 1 - total))
            if not isinstance(chunk, (bytes, bytearray)):
                raise VaultError("input is not binary data")
            if not chunk:
                break
            chunks.append(bytes(chunk))
            total += len(chunk)
    except VaultError:
        raise
    except (OSError, ValueError, AttributeError) as error:
        raise VaultError(_read_error_message(error)) from error
    if total > limit:
        raise VaultError(f"input exceeds {limit} bytes")
    return b"".join(chunks)


def _reject_same_file(source: str, output: Path) -> None:
    try:
        source_info = os.stat(source)
    except FileNotFoundError:
        return
    except OSError as error:
        raise VaultError(_os_message(error, f"cannot read {source}")) from error
    try:
        output_info = os.stat(output)
    except OSError as error:
        raise VaultError(_os_message(error, f"cannot inspect output {output}")) from error
    if source_info.st_ino == output_info.st_ino and source_info.st_dev == output_info.st_dev:
        raise VaultError("output must not be the input file")


def _os_message(error: OSError, fallback: str) -> str:
    detail = error.strerror or str(error).strip()
    if detail:
        return f"{fallback}: {detail}"
    return fallback


def _read_error_message(error: BaseException) -> str:
    if isinstance(error, OSError):
        return _os_message(error, "cannot read input")
    detail = str(error).strip()
    if detail:
        return f"cannot read input: {detail}"
    return "cannot read input"
