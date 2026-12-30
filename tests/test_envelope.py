"""Envelope encoding, parsing, and AES-GCM."""

from __future__ import annotations

import base64
import os

import pytest

from lupaxa.kms_vault.envelope import PREFIX, open_sealed, parse_envelope, seal, wrap_envelope
from lupaxa.kms_vault.errors import VaultError

WRAPPED = b"wrapped-data-key-bytes"
NONCE = b"n" * 12
BODY = b"ciphertext-and-tag!"


def test_wrap_and_parse_round_trip() -> None:
    encoded = wrap_envelope(WRAPPED, NONCE, BODY)
    assert encoded.startswith(PREFIX)
    assert encoded.endswith(b"\n")
    wrapped, nonce, body = parse_envelope(encoded)
    assert wrapped == WRAPPED
    assert nonce == NONCE
    assert body == BODY


def test_parse_ignores_ascii_whitespace() -> None:
    encoded = wrap_envelope(WRAPPED, NONCE, BODY)
    spaced = b" \n" + encoded.replace(b"\n", b" \t\n") + b"\r\n"
    wrapped, nonce, body = parse_envelope(spaced)
    assert (wrapped, nonce, body) == (WRAPPED, NONCE, BODY)


def test_unknown_version_is_rejected() -> None:
    with pytest.raises(VaultError, match="version"):
        parse_envelope(b"kms-vault:v2:AAAA\n")


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\x00\x00",
        b"\x00\x01" + b"x",
        (6145).to_bytes(2, "big") + b"k" * 6145 + NONCE + BODY,
        b"\x00\x04" + WRAPPED[:4] + NONCE + b"short",
    ],
)
def test_malformed_envelope_is_rejected(payload: bytes) -> None:
    encoded = PREFIX + base64.b64encode(payload) + b"\n"
    with pytest.raises(VaultError):
        parse_envelope(encoded)


def test_seal_and_open_round_trip() -> None:
    data_key = os.urandom(32)
    nonce, body = seal(data_key, b"envelope-plaintext", WRAPPED)
    assert len(nonce) == 12
    assert len(body) >= 17
    assert open_sealed(data_key, nonce, body, WRAPPED) == b"envelope-plaintext"


def test_tampered_nonce_fails_gcm() -> None:
    data_key = os.urandom(32)
    nonce, body = seal(data_key, b"envelope-plaintext", WRAPPED)
    bad = bytes([nonce[0] ^ 0x01]) + nonce[1:]
    with pytest.raises(VaultError):
        open_sealed(data_key, bad, body, WRAPPED)


def test_tampered_body_fails_gcm() -> None:
    data_key = os.urandom(32)
    nonce, body = seal(data_key, b"envelope-plaintext", WRAPPED)
    bad = bytes([body[0] ^ 0x01]) + body[1:]
    with pytest.raises(VaultError):
        open_sealed(data_key, nonce, bad, WRAPPED)


def test_tampered_header_fails_gcm() -> None:
    data_key = os.urandom(32)
    nonce, body = seal(data_key, b"envelope-plaintext", WRAPPED)
    with pytest.raises(VaultError):
        open_sealed(data_key, nonce, body, WRAPPED + b"x")


def test_data_key_must_be_32_bytes() -> None:
    with pytest.raises(VaultError, match="32"):
        seal(b"short-key", b"envelope-plaintext", WRAPPED)
