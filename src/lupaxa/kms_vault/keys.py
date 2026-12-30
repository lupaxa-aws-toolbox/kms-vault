"""KMS key normalisation, validation, and listing."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol

from botocore.exceptions import BotoCoreError, ClientError, ParamValidationError

from .errors import VaultError, raise_translated

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_MRK = re.compile(r"^mrk-[0-9a-fA-F]{32}$")
_ALIAS_ARN = re.compile(r"^arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{12}:alias/.+$")
_KEY_ARN = re.compile(r"^arn:[a-z0-9-]+:kms:[a-z0-9-]+:[0-9]{12}:key/.+$")
_ALIAS_NAME = re.compile(r"^alias/[A-Za-z0-9/_-]+$")
_SKIP_LIST_CODES = frozenset({"AccessDeniedException", "NotFoundException", "NotFound"})


class KmsClient(Protocol):
    """Subset of the boto3 KMS client used by this package."""

    def describe_key(self, *, KeyId: str) -> Mapping[str, object]:
        """Describe one KMS key."""
        raise NotImplementedError

    def list_aliases(self, *, Marker: str | None = None) -> Mapping[str, object]:
        """List aliases, optionally continuing from a marker."""
        raise NotImplementedError

    def encrypt(self, *, KeyId: str, Plaintext: bytes, EncryptionAlgorithm: str, EncryptionContext: Mapping[str, str] | None = None) -> Mapping[str, object]:
        """Encrypt a small plaintext blob."""
        raise NotImplementedError

    def decrypt(self, *, CiphertextBlob: bytes, EncryptionAlgorithm: str, KeyId: str | None = None, EncryptionContext: Mapping[str, str] | None = None) -> Mapping[str, object]:
        """Decrypt a ciphertext blob."""
        raise NotImplementedError

    def generate_data_key(self, *, KeyId: str, KeySpec: str, EncryptionContext: Mapping[str, str] | None = None) -> Mapping[str, object]:
        """Generate a data key wrapped by KMS."""
        raise NotImplementedError


@dataclass(frozen=True)
class KmsKey:
    """One resolved KMS key, optionally named by an alias."""

    key_id: str
    arn: str
    alias: str | None = None


@dataclass(frozen=True)
class KeyListing:
    """Usable aliases and warnings collected while listing."""

    keys: tuple[KmsKey, ...]
    warnings: tuple[str, ...]


def normalise_key(value: str) -> str:
    """Return the KeyId form AWS KMS expects, or raise VaultError."""
    if not isinstance(value, str) or value == "":
        raise VaultError("key is empty")
    if value.startswith("arn:"):
        return _normalise_arn(value)
    if value.startswith("alias/"):
        return _validate_alias(value)
    if _UUID.fullmatch(value) or _MRK.fullmatch(value):
        return value
    return _validate_alias(f"alias/{value}")


def resolve_key(client: KmsClient, value: str) -> KmsKey:
    """Describe and validate a usable customer encryption key."""
    key_id = normalise_key(value)
    metadata = _describe(client, key_id)
    _require_usable(metadata)
    alias = _alias_from(key_id)
    return KmsKey(key_id=str(metadata["KeyId"]), arn=str(metadata["Arn"]), alias=alias)


def list_keys(client: KmsClient) -> KeyListing:
    """Return usable aliases sorted by name, with skip warnings."""
    aliases = _all_aliases(client)
    described: dict[str, dict[str, object] | VaultError] = {}
    found: list[KmsKey] = []
    warnings: list[str] = []
    for alias, target in aliases:
        if target not in described:
            described[target] = _describe_for_list(client, target)
        outcome = described[target]
        if isinstance(outcome, VaultError):
            warnings.append(_skip_warning(alias, target, outcome))
            continue
        if not _is_usable(outcome):
            continue
        found.append(KmsKey(key_id=str(outcome["KeyId"]), arn=str(outcome["Arn"]), alias=alias))
    found.sort(key=lambda item: item.alias or "")
    return KeyListing(keys=tuple(found), warnings=tuple(warnings))


def _normalise_arn(value: str) -> str:
    if _KEY_ARN.fullmatch(value):
        return value
    if _ALIAS_ARN.fullmatch(value):
        alias = "alias/" + value.split(":alias/", 1)[1]
        _validate_alias(alias)
        return value
    raise VaultError("key ARN must be a KMS key or alias ARN")


def _validate_alias(alias: str) -> str:
    if alias.startswith("alias/aws/"):
        raise VaultError("alias/aws/ aliases cannot be used")
    if len(alias) > 256:
        raise VaultError("key alias is too long")
    if _ALIAS_NAME.fullmatch(alias) is None:
        raise VaultError("key alias contains invalid characters")
    return alias


def _alias_from(key_id: str) -> str | None:
    if key_id.startswith("alias/"):
        return key_id
    if ":alias/" in key_id:
        return "alias/" + key_id.split(":alias/", 1)[1]
    return None


def _describe(client: KmsClient, key_id: str) -> dict[str, object]:
    try:
        response = client.describe_key(KeyId=key_id)
    except (BotoCoreError, ClientError, ParamValidationError) as error:
        raise_translated(error)
    metadata = response.get("KeyMetadata")
    if not isinstance(metadata, dict):
        raise VaultError("key not found")
    return metadata


def _describe_for_list(client: KmsClient, key_id: str) -> dict[str, object] | VaultError:
    try:
        return _describe(client, key_id)
    except VaultError as error:
        cause = error.__cause__
        if isinstance(cause, ClientError):
            code = str(cause.response.get("Error", {}).get("Code", "") or "")
            if code in _SKIP_LIST_CODES:
                return error
        raise


def _require_usable(metadata: Mapping[str, object]) -> None:
    if metadata.get("KeyManager") != "CUSTOMER":
        raise VaultError("key KeyManager must be CUSTOMER")
    if metadata.get("KeyState") != "Enabled":
        raise VaultError("key KeyState must be Enabled")
    if metadata.get("KeyUsage") != "ENCRYPT_DECRYPT":
        raise VaultError("key KeyUsage must be ENCRYPT_DECRYPT")
    spec = metadata.get("KeySpec") or metadata.get("CustomerMasterKeySpec")
    if spec != "SYMMETRIC_DEFAULT":
        raise VaultError("key KeySpec must be SYMMETRIC_DEFAULT")


def _is_usable(metadata: Mapping[str, object]) -> bool:
    spec = metadata.get("KeySpec") or metadata.get("CustomerMasterKeySpec")
    return metadata.get("KeyManager") == "CUSTOMER" and metadata.get("KeyState") == "Enabled" and metadata.get("KeyUsage") == "ENCRYPT_DECRYPT" and spec == "SYMMETRIC_DEFAULT"


def _all_aliases(client: KmsClient) -> list[tuple[str, str]]:
    collected: list[tuple[str, str]] = []
    marker: str | None = None
    while True:
        try:
            response = client.list_aliases(Marker=marker) if marker else client.list_aliases()
        except (BotoCoreError, ClientError, ParamValidationError) as error:
            raise_translated(error)
        aliases = response.get("Aliases") or []
        if not isinstance(aliases, list):
            raise VaultError("alias listing returned an invalid response")
        for entry in aliases:
            if not isinstance(entry, dict):
                continue
            name = entry.get("AliasName")
            target = entry.get("TargetKeyId")
            if not isinstance(name, str) or name.startswith("alias/aws/") or not isinstance(target, str) or target == "":
                continue
            collected.append((name, target))
        if not response.get("Truncated"):
            break
        next_marker = response.get("NextMarker")
        if not isinstance(next_marker, str) or next_marker == "":
            raise VaultError("alias listing was truncated without a marker")
        marker = next_marker
    return collected


def _skip_warning(alias: str, key_id: str, error: VaultError) -> str:
    cause = error.__cause__
    code = ""
    if isinstance(cause, ClientError):
        code = str(cause.response.get("Error", {}).get("Code", "") or "")
    if code in {"NotFoundException", "NotFound"}:
        return f"Skipping {alias} ({key_id}): key not found"
    return f"Skipping {alias} ({key_id}): access denied"
