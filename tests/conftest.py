"""Keep tests off the developer AWS environment and provide KMS doubles."""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError
from botocore.stub import Stubber
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ACCOUNT = "123456789012"
REGION = "us-east-1"
KEY_ID = "1234abcd-12ab-34cd-56ef-1234567890ab"
KEY_ARN = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEY_ID}"
OTHER_KEY_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
OTHER_KEY_ARN = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{OTHER_KEY_ID}"
CREATED = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture(autouse=True)
def isolated_aws_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Drop ambient AWS settings so a provider cannot see this machine."""
    for key in list(os.environ):
        if key.startswith("AWS_"):
            monkeypatch.delenv(key, raising=False)
    home = tmp_path / "home"
    aws_dir = home / ".aws"
    aws_dir.mkdir(parents=True)
    config = aws_dir / "config"
    credentials = aws_dir / "credentials"
    config.write_text("", encoding="utf-8")
    credentials.write_text("", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(credentials))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)


def key_metadata(
    *,
    key_id: str = KEY_ID,
    arn: str = KEY_ARN,
    key_manager: str = "CUSTOMER",
    key_state: str = "Enabled",
    key_usage: str = "ENCRYPT_DECRYPT",
    key_spec: str = "SYMMETRIC_DEFAULT",
) -> dict[str, Any]:
    """Return a DescribeKey KeyMetadata mapping."""
    return {
        "AWSAccountId": ACCOUNT,
        "KeyId": key_id,
        "Arn": arn,
        "CreationDate": CREATED,
        "Enabled": key_state == "Enabled",
        "Description": "",
        "KeyUsage": key_usage,
        "KeyState": key_state,
        "Origin": "AWS_KMS",
        "KeyManager": key_manager,
        "CustomerMasterKeySpec": key_spec,
        "KeySpec": key_spec,
        "EncryptionAlgorithms": ["SYMMETRIC_DEFAULT"] if key_spec == "SYMMETRIC_DEFAULT" else [],
    }


@pytest.fixture
def kms_stub() -> Iterator[tuple[Any, Stubber]]:
    """Yield a real KMS client paired with a botocore Stubber."""
    client = boto3.client("kms", region_name=REGION, aws_access_key_id="testing", aws_secret_access_key="testing")
    stubber = Stubber(client)
    stubber.activate()
    try:
        yield client, stubber
    finally:
        stubber.deactivate()


class FakeKmsClient:
    """In-memory KMS stand-in for round trips and listing."""

    def __init__(self) -> None:
        self.keys: dict[str, dict[str, Any]] = {}
        self.aliases: dict[str, str | None] = {}
        self.denied: set[str] = set()
        self.missing: set[str] = set()
        self.page_size: int | None = None
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.add_key(KEY_ID, KEY_ARN)
        self.add_alias("alias/app", KEY_ID)
        self.add_alias("alias/application", KEY_ID)
        self.add_alias("alias/aws/s3", KEY_ID)
        self.add_alias("alias/pending", None)

    def add_key(
        self,
        key_id: str,
        arn: str,
        *,
        key_manager: str = "CUSTOMER",
        key_state: str = "Enabled",
        key_usage: str = "ENCRYPT_DECRYPT",
        key_spec: str = "SYMMETRIC_DEFAULT",
        secret: bytes | None = None,
    ) -> None:
        self.keys[key_id] = {
            "metadata": key_metadata(key_id=key_id, arn=arn, key_manager=key_manager, key_state=key_state, key_usage=key_usage, key_spec=key_spec),
            "secret": secret or os.urandom(32),
        }

    def add_alias(self, name: str, key_id: str | None) -> None:
        self.aliases[name] = key_id

    def describe_key(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("describe_key", dict(kwargs)))
        key_id = self._resolve_id(str(kwargs["KeyId"]))
        if key_id in self.denied:
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "denied"}}, "DescribeKey")
        if key_id in self.missing or key_id not in self.keys:
            raise ClientError({"Error": {"Code": "NotFoundException", "Message": "not found"}}, "DescribeKey")
        return {"KeyMetadata": dict(self.keys[key_id]["metadata"])}

    def list_aliases(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("list_aliases", dict(kwargs)))
        names = sorted(self.aliases)
        start = 0
        marker = kwargs.get("Marker")
        if isinstance(marker, str) and marker:
            start = int(marker)
        limit = kwargs.get("Limit") or self.page_size or len(names) or 1
        page = names[start : start + int(limit)]
        aliases = []
        for name in page:
            entry: dict[str, Any] = {"AliasName": name, "AliasArn": f"arn:aws:kms:{REGION}:{ACCOUNT}:{name}"}
            target = self.aliases[name]
            if target is not None:
                entry["TargetKeyId"] = target
            aliases.append(entry)
        nxt = start + len(page)
        truncated = nxt < len(names)
        response: dict[str, Any] = {"Aliases": aliases, "Truncated": truncated}
        if truncated:
            response["NextMarker"] = str(nxt)
        return response

    def encrypt(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("encrypt", dict(kwargs)))
        key = self._key_for(str(kwargs["KeyId"]))
        context = kwargs.get("EncryptionContext")
        blob = self._seal(key, bytes(kwargs["Plaintext"]), context if isinstance(context, Mapping) else None)
        return {"CiphertextBlob": blob, "KeyId": key["metadata"]["Arn"], "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"}

    def decrypt(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("decrypt", dict(kwargs)))
        blob = bytes(kwargs["CiphertextBlob"])
        key_id = blob[:36].decode("ascii")
        if "KeyId" in kwargs and self._resolve_id(str(kwargs["KeyId"])) != key_id:
            raise ClientError({"Error": {"Code": "IncorrectKeyException", "Message": "wrong key"}}, "Decrypt")
        key = self._key_for(key_id)
        context = kwargs.get("EncryptionContext")
        try:
            plaintext = self._open(key, blob, context if isinstance(context, Mapping) else None)
        except Exception as error:
            raise ClientError({"Error": {"Code": "InvalidCiphertextException", "Message": "invalid"}}, "Decrypt") from error
        return {"Plaintext": plaintext, "KeyId": key["metadata"]["Arn"], "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"}

    def generate_data_key(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("generate_data_key", dict(kwargs)))
        key = self._key_for(str(kwargs["KeyId"]))
        data_key = os.urandom(32)
        context = kwargs.get("EncryptionContext")
        wrapped = self._seal(key, data_key, context if isinstance(context, Mapping) else None)
        return {"Plaintext": data_key, "CiphertextBlob": wrapped, "KeyId": key["metadata"]["Arn"]}

    def _resolve_id(self, value: str) -> str:
        if value.startswith("arn:") and ":alias/" in value:
            value = "alias/" + value.split(":alias/", 1)[1]
        if value.startswith("arn:") and ":key/" in value:
            value = value.rsplit("/", 1)[1]
        if value.startswith("alias/"):
            target = self.aliases.get(value)
            if target is None:
                raise ClientError({"Error": {"Code": "NotFoundException", "Message": "not found"}}, "DescribeKey")
            return target
        return value

    def _key_for(self, value: str) -> dict[str, Any]:
        key_id = self._resolve_id(value)
        if key_id not in self.keys:
            raise ClientError({"Error": {"Code": "NotFoundException", "Message": "not found"}}, "Encrypt")
        return self.keys[key_id]

    def _aad(self, key_id: str, context: Mapping[str, str] | None) -> bytes:
        parts = [key_id.encode("ascii")]
        if context:
            for name in sorted(context):
                parts.append(name.encode("utf-8") + b"=" + context[name].encode("utf-8"))
        return b"|".join(parts)

    def _seal(self, key: dict[str, Any], plaintext: bytes, context: Mapping[str, str] | None) -> bytes:
        key_id = str(key["metadata"]["KeyId"])
        nonce = os.urandom(12)
        body = AESGCM(key["secret"]).encrypt(nonce, plaintext, self._aad(key_id, context))
        return key_id.encode("ascii") + nonce + body

    def _open(self, key: dict[str, Any], blob: bytes, context: Mapping[str, str] | None) -> bytes:
        key_id = blob[:36].decode("ascii")
        nonce = blob[36:48]
        body = blob[48:]
        return AESGCM(key["secret"]).decrypt(nonce, body, self._aad(key_id, context))


@pytest.fixture
def fake_kms() -> FakeKmsClient:
    """Return an in-memory KMS client with a usable customer key."""
    return FakeKmsClient()
