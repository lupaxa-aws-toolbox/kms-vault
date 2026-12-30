"""KMS client creation, encryption, and decryption."""

from __future__ import annotations

import base64
import os
from collections.abc import Callable, Mapping

import boto3
from botocore.exceptions import BotoCoreError, ClientError, ParamValidationError

from .envelope import decode_base64, open_sealed, parse_envelope, seal, strip_ascii_whitespace, wrap_envelope
from .errors import VaultError, raise_translated
from .keys import KmsClient, resolve_key

DIRECT_LIMIT = 4096
MAX_PLAINTEXT = 64 * 1024 * 1024
MAX_ENCODED = 96 * 1024 * 1024
_MAX_DIRECT_CIPHERTEXT = 6144
_ALGORITHM = "SYMMETRIC_DEFAULT"


def create_client(profile: str | None = None, region: str | None = None) -> KmsClient:
    """Create a KMS client from the standard boto3 credential chain."""
    kwargs: dict[str, str] = {}
    if profile is not None:
        kwargs["profile_name"] = profile
    resolved_region = region if region is not None else _region_from_aws_region()
    if resolved_region is not None:
        kwargs["region_name"] = resolved_region
    try:
        session = boto3.Session(**kwargs)
        client: KmsClient = session.client("kms")
        return client
    except (BotoCoreError, ClientError, ParamValidationError) as error:
        raise_translated(error)
    except ValueError as error:
        text = str(error).strip()
        raise VaultError(text or "AWS client creation failed") from error


def _region_from_aws_region() -> str | None:
    value = os.environ.get("AWS_REGION")
    if value:
        return value
    return None


def encrypt(client: KmsClient, plaintext: bytes, key: str, context: Mapping[str, str] | None = None) -> bytes:
    """Encrypt plaintext and return the encoded output, including a trailing newline."""
    if len(plaintext) == 0:
        raise VaultError("plaintext is empty")
    if len(plaintext) > MAX_PLAINTEXT:
        raise VaultError("plaintext exceeds 64 MiB")
    resolved = resolve_key(client, key)
    extra = _context_kwargs(context)
    if len(plaintext) <= DIRECT_LIMIT:
        response = _encrypt_direct(client, resolved.arn, plaintext, extra)
        blob = response.get("CiphertextBlob")
        if not isinstance(blob, (bytes, bytearray)):
            raise VaultError("KMS encrypt returned no ciphertext")
        return base64.b64encode(bytes(blob)) + b"\n"
    response = _generate_data_key(client, resolved.arn, extra)
    data_key = response.get("Plaintext")
    wrapped = response.get("CiphertextBlob")
    if not isinstance(data_key, (bytes, bytearray)) or not isinstance(wrapped, (bytes, bytearray)):
        raise VaultError("KMS generate data key returned incomplete material")
    if len(data_key) != 32:
        raise VaultError("data key must be 32 bytes")
    nonce, body = seal(bytes(data_key), plaintext, bytes(wrapped))
    return wrap_envelope(bytes(wrapped), nonce, body)


def decrypt(client: KmsClient, encoded: bytes, key: str | None = None, context: Mapping[str, str] | None = None) -> bytes:
    """Decrypt encoded input and return the plaintext exactly."""
    kind, material = _parse_encoded(encoded)
    key_id = resolve_key(client, key).arn if key is not None else None
    extra = _context_kwargs(context)
    if kind == "direct":
        if not isinstance(material, (bytes, bytearray)):
            raise VaultError("direct ciphertext length is invalid")
        response = _decrypt_blob(client, bytes(material), key_id, extra)
        plaintext = response.get("Plaintext")
        if not isinstance(plaintext, (bytes, bytearray)):
            raise VaultError("KMS decrypt returned no plaintext")
        return bytes(plaintext)
    if not isinstance(material, tuple) or len(material) != 3:
        raise VaultError("envelope is malformed")
    wrapped, nonce, body = material
    response = _decrypt_blob(client, wrapped, key_id, extra)
    data_key = response.get("Plaintext")
    if not isinstance(data_key, (bytes, bytearray)):
        raise VaultError("KMS decrypt returned no plaintext")
    if len(data_key) != 32:
        raise VaultError("data key must be 32 bytes")
    return open_sealed(bytes(data_key), nonce, body, wrapped)


def _parse_encoded(encoded: bytes) -> tuple[str, bytes | tuple[bytes, bytes, bytes]]:
    if len(encoded) > MAX_ENCODED:
        raise VaultError("encoded input exceeds 96 MiB")
    cleaned = strip_ascii_whitespace(encoded)
    if cleaned.startswith(b"kms-vault:"):
        return "envelope", parse_envelope(cleaned)
    blob = decode_base64(cleaned)
    if len(blob) == 0 or len(blob) > _MAX_DIRECT_CIPHERTEXT:
        raise VaultError("direct ciphertext length is invalid")
    return "direct", blob


def _context_kwargs(context: Mapping[str, str] | None) -> dict[str, str] | None:
    if not context:
        return None
    return dict(context)


def _encrypt_direct(client: KmsClient, key_id: str, plaintext: bytes, context: dict[str, str] | None) -> Mapping[str, object]:
    if context is None:
        return _invoke(lambda: client.encrypt(KeyId=key_id, Plaintext=plaintext, EncryptionAlgorithm=_ALGORITHM))
    return _invoke(lambda: client.encrypt(KeyId=key_id, Plaintext=plaintext, EncryptionAlgorithm=_ALGORITHM, EncryptionContext=context))


def _generate_data_key(client: KmsClient, key_id: str, context: dict[str, str] | None) -> Mapping[str, object]:
    if context is None:
        return _invoke(lambda: client.generate_data_key(KeyId=key_id, KeySpec="AES_256"))
    return _invoke(lambda: client.generate_data_key(KeyId=key_id, KeySpec="AES_256", EncryptionContext=context))


def _decrypt_blob(client: KmsClient, blob: bytes, key_id: str | None, context: dict[str, str] | None) -> Mapping[str, object]:
    if key_id is None and context is None:
        return _invoke(lambda: client.decrypt(CiphertextBlob=blob, EncryptionAlgorithm=_ALGORITHM))
    if key_id is None:
        return _invoke(lambda: client.decrypt(CiphertextBlob=blob, EncryptionAlgorithm=_ALGORITHM, EncryptionContext=context))
    if context is None:
        return _invoke(lambda: client.decrypt(CiphertextBlob=blob, EncryptionAlgorithm=_ALGORITHM, KeyId=key_id))
    return _invoke(lambda: client.decrypt(CiphertextBlob=blob, EncryptionAlgorithm=_ALGORITHM, KeyId=key_id, EncryptionContext=context))


def _invoke(call: Callable[[], Mapping[str, object]]) -> Mapping[str, object]:
    try:
        response = call()
    except (BotoCoreError, ClientError, ParamValidationError) as error:
        raise_translated(error)
    if not isinstance(response, Mapping):
        raise VaultError("AWS request failed")
    return response
