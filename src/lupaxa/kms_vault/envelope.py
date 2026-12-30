"""Envelope encoding, parsing, and AES-256-GCM."""

from __future__ import annotations

import base64
import binascii
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import VaultError

PREFIX = b"kms-vault:v1:"
_VERSION_MARK = b"kms-vault:"
_NONCE_SIZE = 12
_TAG_SIZE = 16
_MAX_WRAPPED = 6144
_DATA_KEY_SIZE = 32


def wrap_envelope(wrapped_key: bytes, nonce: bytes, body: bytes) -> bytes:
    """Return the encoded envelope, including the trailing newline."""
    payload = _pack(wrapped_key, nonce, body)
    return PREFIX + base64.b64encode(payload) + b"\n"


def parse_envelope(encoded: bytes) -> tuple[bytes, bytes, bytes]:
    """Parse an encoded envelope into wrapped key, nonce, and body."""
    cleaned = strip_ascii_whitespace(encoded)
    if cleaned.startswith(_VERSION_MARK) and not cleaned.startswith(PREFIX):
        raise VaultError("unknown envelope version")
    if not cleaned.startswith(PREFIX):
        raise VaultError("input is not a kms-vault envelope")
    payload = decode_base64(cleaned[len(PREFIX) :])
    return unpack_payload(payload)


def unpack_payload(payload: bytes) -> tuple[bytes, bytes, bytes]:
    """Split a decoded envelope payload."""
    if len(payload) < 2:
        raise VaultError("envelope is malformed")
    length = int.from_bytes(payload[:2], "big")
    if length < 1 or length > _MAX_WRAPPED:
        raise VaultError("envelope wrapped key length is invalid")
    header_end = 2 + length
    nonce_end = header_end + _NONCE_SIZE
    if len(payload) < nonce_end + _TAG_SIZE + 1:
        raise VaultError("envelope is malformed")
    wrapped = payload[2:header_end]
    nonce = payload[header_end:nonce_end]
    body = payload[nonce_end:]
    if len(body) < _TAG_SIZE + 1:
        raise VaultError("envelope is malformed")
    return wrapped, nonce, body


def seal(data_key: bytes, plaintext: bytes, wrapped_key: bytes) -> tuple[bytes, bytes]:
    """Encrypt plaintext with AES-256-GCM and the envelope associated data."""
    _require_data_key(data_key)
    nonce = os.urandom(_NONCE_SIZE)
    body = AESGCM(data_key).encrypt(nonce, plaintext, associated_data(wrapped_key))
    return nonce, body


def open_sealed(data_key: bytes, nonce: bytes, body: bytes, wrapped_key: bytes) -> bytes:
    """Decrypt an envelope body or raise VaultError."""
    _require_data_key(data_key)
    if len(nonce) != _NONCE_SIZE:
        raise VaultError("envelope nonce is invalid")
    try:
        return AESGCM(data_key).decrypt(nonce, body, associated_data(wrapped_key))
    except InvalidTag as error:
        raise VaultError("envelope authentication failed") from error


def associated_data(wrapped_key: bytes) -> bytes:
    """Return the GCM associated data for a wrapped data key."""
    length = len(wrapped_key).to_bytes(2, "big")
    return PREFIX + length + wrapped_key


def strip_ascii_whitespace(data: bytes) -> bytes:
    """Remove ASCII whitespace from encoded input."""
    return b"".join(data.split())


def decode_base64(data: bytes) -> bytes:
    """Decode standard base64 strictly."""
    try:
        return base64.b64decode(data, validate=True)
    except (binascii.Error, ValueError) as error:
        raise VaultError("input is not valid base64") from error


def _pack(wrapped_key: bytes, nonce: bytes, body: bytes) -> bytes:
    length = len(wrapped_key)
    if length < 1 or length > _MAX_WRAPPED:
        raise VaultError("envelope wrapped key length is invalid")
    if len(nonce) != _NONCE_SIZE:
        raise VaultError("envelope nonce is invalid")
    if len(body) < _TAG_SIZE + 1:
        raise VaultError("envelope is malformed")
    return length.to_bytes(2, "big") + wrapped_key + nonce + body


def _require_data_key(data_key: bytes) -> None:
    if len(data_key) != _DATA_KEY_SIZE:
        raise VaultError("data key must be 32 bytes")
