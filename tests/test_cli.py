"""CLI commands, safe files, and error handling."""

from __future__ import annotations

import io
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

from conftest import FakeKmsClient
from lupaxa.kms_vault.cli import run
from lupaxa.kms_vault.vault import encrypt


class _Stdin:
    def __init__(self, data: bytes) -> None:
        self.buffer = io.BytesIO(data)


class _Stdout:
    def __init__(self) -> None:
        self.buffer = io.BytesIO()

    def flush(self) -> None:
        return None


def _patch_stdio(monkeypatch: pytest.MonkeyPatch, stdin: bytes = b"") -> _Stdout:
    stdout = _Stdout()
    monkeypatch.setattr(sys, "stdin", _Stdin(stdin))
    monkeypatch.setattr(sys, "stdout", stdout)
    return stdout


def _patch_client(monkeypatch: pytest.MonkeyPatch, client: FakeKmsClient) -> dict[str, str | None]:
    seen: dict[str, str | None] = {}

    def fake_create(profile: str | None = None, region: str | None = None) -> FakeKmsClient:
        seen["profile"] = profile
        seen["region"] = region
        return client

    monkeypatch.setattr("lupaxa.kms_vault.cli.create_client", fake_create)
    return seen


def test_help_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["--help"]) == 0
    captured = capsys.readouterr()
    assert "encrypt" in captured.out
    assert captured.err == ""


def test_version_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["--version"]) == 0
    captured = capsys.readouterr()
    assert captured.out.strip() != ""
    assert captured.err == ""


def test_missing_command_is_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert run([]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "kms-vault: error:" in captured.err


def test_encrypt_requires_input_and_key(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["encrypt", "--key", "app"]) == 2
    assert run(["encrypt", "secret.bin"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""


def test_force_without_output_is_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["encrypt", "-", "--key", "app", "--force"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "force" in captured.err.lower()


def test_duplicate_context_is_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["encrypt", "-", "--key", "app", "--context", "env=prod", "--context", "env=dev"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""


def test_empty_context_name_is_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["encrypt", "-", "--key", "app", "--context", "=prod"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""


def test_context_without_equals_is_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["encrypt", "-", "--key", "app", "--context", "env"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "kms-vault: error:" in captured.err
    assert "NAME=VALUE" in captured.err


def test_list_prints_usable_aliases(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, capsys: pytest.CaptureFixture[str]) -> None:
    _patch_client(monkeypatch, fake_kms)
    assert run(["list"]) == 0
    captured = capsys.readouterr()
    assert captured.out == "alias/app\t1234abcd-12ab-34cd-56ef-1234567890ab\nalias/application\t1234abcd-12ab-34cd-56ef-1234567890ab\n"
    assert "alias/aws/" not in captured.out


def test_list_prints_skip_warnings(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, capsys: pytest.CaptureFixture[str]) -> None:
    fake_kms.denied.add("1234abcd-12ab-34cd-56ef-1234567890ab")
    _patch_client(monkeypatch, fake_kms)
    assert run(["list"]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Skipping alias/app" in captured.err
    assert "access denied" in captured.err


def test_list_warns_and_succeeds_when_nothing_usable(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, capsys: pytest.CaptureFixture[str]) -> None:
    fake_kms.aliases.clear()
    _patch_client(monkeypatch, fake_kms)
    assert run(["list"]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err != ""


def test_profile_and_region_are_forwarded(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, tmp_path: Path) -> None:
    seen = _patch_client(monkeypatch, fake_kms)
    source = tmp_path / "plain.bin"
    source.write_bytes(b"secret")
    assert run(["encrypt", str(source), "--key", "app", "--profile", "prod", "--region", "eu-west-2"]) == 0
    assert seen == {"profile": "prod", "region": "eu-west-2"}


def test_binary_round_trip_through_stdout(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient) -> None:
    _patch_client(monkeypatch, fake_kms)
    payload = bytes(range(256))
    encrypted_out = _patch_stdio(monkeypatch, payload)
    assert run(["encrypt", "-", "--key", "app"]) == 0
    encoded = encrypted_out.buffer.getvalue()
    assert encoded.endswith(b"\n")
    decrypted_out = _patch_stdio(monkeypatch, encoded)
    assert run(["decrypt", "-"]) == 0
    assert decrypted_out.buffer.getvalue() == payload


def test_encrypt_writes_file_and_reports_on_stderr(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _patch_client(monkeypatch, fake_kms)
    source = tmp_path / "plain.bin"
    output = tmp_path / "secret.kms"
    source.write_bytes(b"secret")
    previous = os.umask(0o022)
    try:
        assert run(["encrypt", str(source), "-k", "app", "-o", str(output)]) == 0
    finally:
        os.umask(previous)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"Wrote {output}\n"
    assert output.read_bytes().endswith(b"\n")
    assert stat.S_IMODE(output.stat().st_mode) == 0o600


def test_failed_kms_call_leaves_output_untouched_and_stdout_empty(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _patch_client(monkeypatch, fake_kms)
    source = tmp_path / "plain.bin"
    output = tmp_path / "secret.kms"
    source.write_bytes(b"secret")
    output.write_bytes(b"keep-me")

    def boom(**kwargs: object) -> dict[str, object]:
        raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "denied"}}, "Encrypt")

    fake_kms.encrypt = boom  # type: ignore[method-assign]
    assert run(["encrypt", str(source), "--key", "app", "--output", str(output), "--force"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("kms-vault: error: ")
    assert "Traceback" not in captured.err
    assert output.read_bytes() == b"keep-me"


def test_same_file_output_is_rejected(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _patch_client(monkeypatch, fake_kms)
    source = tmp_path / "same.bin"
    source.write_bytes(b"secret")
    assert run(["encrypt", str(source), "--key", "app", "--output", str(source), "--force"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert source.read_bytes() == b"secret"
    assert fake_kms.calls == []


def test_hard_link_output_is_rejected(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _patch_client(monkeypatch, fake_kms)
    source = tmp_path / "in.bin"
    output = tmp_path / "out.bin"
    source.write_bytes(b"secret")
    os.link(source, output)
    assert run(["encrypt", str(source), "--key", "app", "--output", str(output), "--force"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert source.read_bytes() == b"secret"
    assert fake_kms.calls == []


def test_existing_output_without_force_does_not_call_kms(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _patch_client(monkeypatch, fake_kms)
    source = tmp_path / "in.bin"
    output = tmp_path / "out.bin"
    source.write_bytes(b"secret")
    output.write_bytes(b"old")
    assert run(["encrypt", str(source), "--key", "app", "--output", str(output)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert output.read_bytes() == b"old"
    assert fake_kms.calls == []


def test_output_checks_run_before_reading_missing_input(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _patch_client(monkeypatch, fake_kms)
    output = tmp_path / "out.bin"
    output.write_bytes(b"old")
    missing = tmp_path / "missing.bin"
    assert run(["encrypt", str(missing), "--key", "app", "--output", str(output)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert output.read_bytes() == b"old"
    assert fake_kms.calls == []


def test_decrypt_file_round_trip(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, tmp_path: Path) -> None:
    _patch_client(monkeypatch, fake_kms)
    source = tmp_path / "plain.bin"
    encoded_path = tmp_path / "plain.kms"
    restored = tmp_path / "plain.out"
    source.write_bytes(b"round-trip")
    assert run(["encrypt", str(source), "--key", "app", "--output", str(encoded_path)]) == 0
    assert run(["decrypt", str(encoded_path), "--output", str(restored)]) == 0
    assert restored.read_bytes() == b"round-trip"


def test_encrypt_rejects_oversized_plaintext(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _patch_client(monkeypatch, fake_kms)
    source = tmp_path / "huge.bin"
    source.write_bytes(b"x" * (64 * 1024 * 1024 + 1))
    assert run(["encrypt", str(source), "--key", "app"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert fake_kms.calls == []


def test_error_prints_only_vault_error_text(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, capsys: pytest.CaptureFixture[str]) -> None:
    _patch_client(monkeypatch, fake_kms)
    encoded = encrypt(fake_kms, b"secret", "app")
    stdout = _patch_stdio(monkeypatch, encoded)
    assert run(["decrypt", "-", "--context", "env=prod"]) == 1
    captured = capsys.readouterr()
    assert stdout.buffer.getvalue() == b""
    assert captured.err.startswith("kms-vault: error: ")
    assert "Traceback" not in captured.err
    assert "__cause__" not in captured.err


def test_closed_stdin_is_a_clean_error(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    stdin = io.BytesIO(b"secret")
    stdin.close()

    class _ClosedStdin:
        buffer = stdin

    monkeypatch.setattr(sys, "stdin", _ClosedStdin())
    assert run(["encrypt", "-", "--key", "app"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("kms-vault: error: ")
    assert "Traceback" not in captured.err


def test_missing_stdin_is_a_clean_error(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(sys, "stdin", None)
    assert run(["encrypt", "-", "--key", "app"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("kms-vault: error: ")
    assert "Traceback" not in captured.err


def test_missing_stdout_is_a_clean_error(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _patch_client(monkeypatch, fake_kms)
    source = tmp_path / "plain.bin"
    source.write_bytes(b"secret")
    monkeypatch.setattr(sys, "stdout", None)
    assert run(["encrypt", str(source), "--key", "app"]) == 1
    captured = capsys.readouterr()
    assert "kms-vault: error:" in captured.err
    assert "Traceback" not in captured.err
    assert fake_kms.calls == []


def test_missing_stdout_decrypt_does_not_call_kms(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _patch_client(monkeypatch, fake_kms)
    source = tmp_path / "secret.kms"
    source.write_bytes(encrypt(fake_kms, b"secret", "app"))
    fake_kms.calls.clear()
    monkeypatch.setattr(sys, "stdout", None)
    assert run(["decrypt", str(source)]) == 1
    captured = capsys.readouterr()
    assert "kms-vault: error:" in captured.err
    assert "Traceback" not in captured.err
    assert fake_kms.calls == []


def test_missing_stdout_list_is_a_clean_error(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient, capsys: pytest.CaptureFixture[str]) -> None:
    _patch_client(monkeypatch, fake_kms)
    # Python sets sys.stdout to None when file descriptor 1 is closed at startup.
    monkeypatch.setattr(sys, "stdout", None)
    assert run(["list"]) == 1
    captured = capsys.readouterr()
    assert "kms-vault: error: stdout is closed" in captured.err
    assert "Traceback" not in captured.err
    assert fake_kms.calls == []


def test_missing_credentials_through_cli(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.delenv("AWS_ACCESS_KEY_ID")
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY")
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    assert run(["list"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("kms-vault: error: ")
    assert "Traceback" not in captured.err
    assert "credential" in captured.err.lower()


def test_broken_stdout_pipe_exits_cleanly() -> None:
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    env = os.environ.copy()
    src = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "lupaxa.kms_vault", "--help"],
            stdout=write_fd,
            stderr=subprocess.PIPE,
            env=env,
            check=False,
        )
    finally:
        os.close(write_fd)
    stderr = completed.stderr.decode("utf-8", errors="replace")
    assert completed.returncode == 1
    assert "kms-vault: error:" in stderr
    assert "Traceback" not in stderr
    assert "BrokenPipeError" not in stderr


def test_context_is_forwarded(monkeypatch: pytest.MonkeyPatch, fake_kms: FakeKmsClient) -> None:
    _patch_client(monkeypatch, fake_kms)
    encrypted_out = _patch_stdio(monkeypatch, b"secret")
    assert run(["encrypt", "-", "--key", "app", "--context", "env=prod"]) == 0
    encoded = encrypted_out.buffer.getvalue()
    decrypted_out = _patch_stdio(monkeypatch, encoded)
    assert run(["decrypt", "-", "--context", "env=prod"]) == 0
    assert decrypted_out.buffer.getvalue() == b"secret"
    encrypt_calls = [kwargs for name, kwargs in fake_kms.calls if name == "encrypt"]
    assert encrypt_calls[0]["EncryptionContext"] == {"env": "prod"}
