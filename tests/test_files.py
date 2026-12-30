"""Bounded input reads and atomic owner-only output writes."""

from __future__ import annotations

import io
import os
import stat
from pathlib import Path

import pytest

from lupaxa.kms_vault.errors import VaultError
from lupaxa.kms_vault.files import check_output, read_input, write_output


def test_read_input_from_regular_file(tmp_path: Path) -> None:
    source = tmp_path / "plain.bin"
    source.write_bytes(b"secret-bytes")
    assert read_input(str(source), 64, io.BytesIO()) == b"secret-bytes"


def test_read_input_follows_symlink_to_regular_file(tmp_path: Path) -> None:
    target = tmp_path / "plain.bin"
    target.write_bytes(b"via-link")
    link = tmp_path / "alias.bin"
    link.symlink_to(target)
    assert read_input(str(link), 64, io.BytesIO()) == b"via-link"


def test_read_input_from_stdin_dash() -> None:
    assert read_input("-", 64, io.BytesIO(b"from-stdin")) == b"from-stdin"


def test_read_input_rejects_directory(tmp_path: Path) -> None:
    with pytest.raises(VaultError, match="regular file"):
        read_input(str(tmp_path), 64, io.BytesIO())


def test_read_input_rejects_missing_file(tmp_path: Path) -> None:
    missing = tmp_path / "missing.bin"
    with pytest.raises(VaultError):
        read_input(str(missing), 64, io.BytesIO())


def test_read_input_rejects_oversized_without_loading_all(tmp_path: Path) -> None:
    source = tmp_path / "big.bin"
    source.write_bytes(b"x" * 20)
    with pytest.raises(VaultError, match="exceeds"):
        read_input(str(source), 8, io.BytesIO())


def test_read_input_rejects_oversized_stdin() -> None:
    with pytest.raises(VaultError, match="exceeds"):
        read_input("-", 4, io.BytesIO(b"12345"))


def test_read_input_maps_closed_stdin_to_vault_error() -> None:
    stdin = io.BytesIO(b"secret")
    stdin.close()
    with pytest.raises(VaultError, match="closed|cannot read"):
        read_input("-", 64, stdin)


def test_read_input_reads_in_chunks() -> None:
    class Tracking(io.BytesIO):
        def __init__(self, data: bytes) -> None:
            super().__init__(data)
            self.sizes: list[int] = []

        def read(self, size: int | None = -1) -> bytes:
            self.sizes.append(-1 if size is None else size)
            return super().read(size)

    data = b"x" * (2 * 1024 * 1024 + 10)
    handle = Tracking(data)
    assert read_input("-", 3 * 1024 * 1024, handle) == data
    assert handle.sizes
    assert max(handle.sizes) <= 1024 * 1024
    assert all(size > 0 for size in handle.sizes)


def test_check_output_allows_missing_file(tmp_path: Path) -> None:
    source = tmp_path / "in.bin"
    source.write_bytes(b"data")
    check_output(str(source), tmp_path / "out.bin", force=False)


def test_check_output_requires_force_when_file_exists(tmp_path: Path) -> None:
    source = tmp_path / "in.bin"
    output = tmp_path / "out.bin"
    source.write_bytes(b"data")
    output.write_bytes(b"old")
    with pytest.raises(VaultError, match="--force"):
        check_output(str(source), output, force=False)
    check_output(str(source), output, force=True)


def test_check_output_rejects_missing_parent(tmp_path: Path) -> None:
    source = tmp_path / "in.bin"
    source.write_bytes(b"data")
    with pytest.raises(VaultError, match="parent"):
        check_output(str(source), tmp_path / "missing" / "out.bin", force=False)


def test_check_output_rejects_directory(tmp_path: Path) -> None:
    source = tmp_path / "in.bin"
    source.write_bytes(b"data")
    with pytest.raises(VaultError):
        check_output(str(source), tmp_path, force=True)


def test_check_output_rejects_symlink(tmp_path: Path) -> None:
    source = tmp_path / "in.bin"
    target = tmp_path / "target.bin"
    link = tmp_path / "out.bin"
    source.write_bytes(b"data")
    target.write_bytes(b"old")
    link.symlink_to(target)
    with pytest.raises(VaultError, match="symlink"):
        check_output(str(source), link, force=True)


def test_check_output_rejects_same_file(tmp_path: Path) -> None:
    source = tmp_path / "same.bin"
    source.write_bytes(b"data")
    with pytest.raises(VaultError, match="input"):
        check_output(str(source), source, force=True)


def test_check_output_rejects_hard_link(tmp_path: Path) -> None:
    source = tmp_path / "in.bin"
    output = tmp_path / "out.bin"
    source.write_bytes(b"data")
    os.link(source, output)
    with pytest.raises(VaultError, match="input"):
        check_output(str(source), output, force=True)


def test_check_output_skips_same_file_for_stdin(tmp_path: Path) -> None:
    output = tmp_path / "out.bin"
    check_output("-", output, force=False)


def test_check_output_raises_when_input_stat_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "in.bin"
    output = tmp_path / "out.bin"
    source.write_bytes(b"data")
    output.write_bytes(b"old")
    real_stat = os.stat

    def fake_stat(path: str | os.PathLike[str], *args: object, **kwargs: object) -> os.stat_result:
        if Path(path) == source:
            raise PermissionError("denied")
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", fake_stat)
    with pytest.raises(VaultError, match="cannot|denied|input"):
        check_output(str(source), output, force=True)


def test_check_output_skips_same_file_when_input_is_missing(tmp_path: Path) -> None:
    source = tmp_path / "missing.bin"
    output = tmp_path / "out.bin"
    output.write_bytes(b"old")
    check_output(str(source), output, force=True)


def test_write_output_creates_mode_0600_under_umask_022(tmp_path: Path) -> None:
    output = tmp_path / "out.bin"
    previous = os.umask(0o022)
    try:
        write_output(output, b"cipher", force=False)
    finally:
        os.umask(previous)
    assert output.read_bytes() == b"cipher"
    assert stat.S_IMODE(output.stat().st_mode) == 0o600


def test_write_output_replaces_with_force(tmp_path: Path) -> None:
    output = tmp_path / "out.bin"
    output.write_bytes(b"old")
    write_output(output, b"new", force=True)
    assert output.read_bytes() == b"new"
    assert stat.S_IMODE(output.stat().st_mode) == 0o600


def test_write_output_does_not_overwrite_without_force(tmp_path: Path) -> None:
    output = tmp_path / "out.bin"
    output.write_bytes(b"old")
    with pytest.raises(VaultError, match="--force"):
        write_output(output, b"new", force=False)
    assert output.read_bytes() == b"old"


def test_write_output_leaves_existing_file_when_link_unsupported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    output = tmp_path / "out.bin"

    def boom(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        raise OSError(1, "Operation not permitted")

    monkeypatch.setattr(os, "link", boom)
    with pytest.raises(VaultError, match="--force"):
        write_output(output, b"cipher", force=False)
    assert not output.exists()
    leftovers = [path.name for path in tmp_path.iterdir() if path.name.startswith(".kms-vault-")]
    assert leftovers == []


def test_write_output_removes_temporary_file_after_success(tmp_path: Path) -> None:
    output = tmp_path / "out.bin"
    write_output(output, b"cipher", force=False)
    leftovers = [path.name for path in tmp_path.iterdir() if path.name.startswith(".kms-vault-")]
    assert leftovers == []
    assert output.read_bytes() == b"cipher"
