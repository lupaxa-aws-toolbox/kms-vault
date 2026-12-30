"""Encrypt, decrypt, client creation, and format boundaries."""

from __future__ import annotations

import base64
from datetime import UTC, datetime

import pytest
from botocore.exceptions import ParamValidationError

from lupaxa.kms_vault.envelope import PREFIX, open_sealed, parse_envelope, seal, wrap_envelope
from lupaxa.kms_vault.errors import VaultError
from lupaxa.kms_vault.vault import DIRECT_LIMIT, MAX_ENCODED, MAX_PLAINTEXT, create_client, decrypt, encrypt

ACCOUNT = "123456789012"
REGION = "us-east-1"
KEY_ID = "1234abcd-12ab-34cd-56ef-1234567890ab"
KEY_ARN = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEY_ID}"


def key_metadata() -> dict[str, object]:
    return {
        "AWSAccountId": ACCOUNT,
        "KeyId": KEY_ID,
        "Arn": KEY_ARN,
        "CreationDate": datetime(2026, 1, 1, tzinfo=UTC),
        "Enabled": True,
        "Description": "",
        "KeyUsage": "ENCRYPT_DECRYPT",
        "KeyState": "Enabled",
        "Origin": "AWS_KMS",
        "KeyManager": "CUSTOMER",
        "CustomerMasterKeySpec": "SYMMETRIC_DEFAULT",
        "KeySpec": "SYMMETRIC_DEFAULT",
        "EncryptionAlgorithms": ["SYMMETRIC_DEFAULT"],
    }


def test_limits_match_the_spec() -> None:
    assert DIRECT_LIMIT == 4096
    assert MAX_PLAINTEXT == 64 * 1024 * 1024
    assert MAX_ENCODED == 96 * 1024 * 1024


def test_create_client_uses_region() -> None:
    client = create_client(region="eu-west-2")
    assert client.meta.region_name == "eu-west-2"
    assert hasattr(client, "encrypt")


def test_create_client_missing_profile() -> None:
    with pytest.raises(VaultError, match="could not be found|profile"):
        create_client(profile="does-not-exist")


def test_create_client_invalid_region() -> None:
    with pytest.raises(VaultError, match="region"):
        create_client(region="not a region!")


def test_create_client_empty_region() -> None:
    with pytest.raises(VaultError, match="endpoint|region|Invalid"):
        create_client(region="")


def test_create_client_invalid_endpoint_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ENDPOINT_URL", "not-a-url")
    with pytest.raises(VaultError, match="endpoint|Invalid"):
        create_client()


def test_create_client_missing_region(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AWS_DEFAULT_REGION")
    monkeypatch.delenv("AWS_REGION", raising=False)
    with pytest.raises(VaultError, match="--region"):
        create_client()


def test_create_client_aws_region_takes_precedence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-2")
    client = create_client()
    assert client.meta.region_name == "eu-west-1"


def test_create_client_empty_aws_region_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_REGION", "")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-west-2")
    client = create_client()
    assert client.meta.region_name == "us-west-2"


def test_create_client_region_argument_beats_aws_region(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    client = create_client(region="eu-west-2")
    assert client.meta.region_name == "eu-west-2"


def test_direct_encrypt_returns_legacy_base64(kms_stub) -> None:
    client, stubber = kms_stub
    blob = b"direct-ciphertext-blob"
    stubber.add_response("describe_key", {"KeyMetadata": key_metadata()}, {"KeyId": "alias/app"})
    stubber.add_response(
        "encrypt",
        {"CiphertextBlob": blob, "KeyId": KEY_ARN, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"},
        {"KeyId": KEY_ARN, "Plaintext": b"secret", "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"},
    )
    encoded = encrypt(client, b"secret", "app")
    assert encoded == base64.b64encode(blob) + b"\n"
    stubber.assert_no_pending_responses()


def test_encrypt_passes_context_when_given(kms_stub) -> None:
    client, stubber = kms_stub
    stubber.add_response("describe_key", {"KeyMetadata": key_metadata()}, {"KeyId": "alias/app"})
    stubber.add_response(
        "encrypt",
        {"CiphertextBlob": b"blob", "KeyId": KEY_ARN, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"},
        {"KeyId": KEY_ARN, "Plaintext": b"secret", "EncryptionAlgorithm": "SYMMETRIC_DEFAULT", "EncryptionContext": {"env": "prod"}},
    )
    encrypt(client, b"secret", "app", {"env": "prod"})
    stubber.assert_no_pending_responses()


def test_encrypt_omits_empty_context(kms_stub) -> None:
    client, stubber = kms_stub
    stubber.add_response("describe_key", {"KeyMetadata": key_metadata()}, {"KeyId": "alias/app"})
    stubber.add_response(
        "encrypt",
        {"CiphertextBlob": b"blob", "KeyId": KEY_ARN, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"},
        {"KeyId": KEY_ARN, "Plaintext": b"secret", "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"},
    )
    encrypt(client, b"secret", "app", {})
    stubber.assert_no_pending_responses()


def test_empty_plaintext_is_rejected_before_describe_key() -> None:
    class Boom:
        def describe_key(self, **kwargs: object) -> dict[str, object]:
            raise AssertionError("DescribeKey must not run")

    with pytest.raises(VaultError, match="empty"):
        encrypt(Boom(), b"", "app")


def test_oversized_plaintext_is_rejected_before_describe_key() -> None:
    class Boom:
        def describe_key(self, **kwargs: object) -> dict[str, object]:
            raise AssertionError("DescribeKey must not run")

    with pytest.raises(VaultError):
        encrypt(Boom(), b"x" * (MAX_PLAINTEXT + 1), "app")


def test_direct_limit_uses_encrypt(fake_kms) -> None:
    encoded = encrypt(fake_kms, b"a" * DIRECT_LIMIT, "app")
    assert not encoded.startswith(PREFIX)
    assert encoded.endswith(b"\n")
    assert decrypt(fake_kms, encoded) == b"a" * DIRECT_LIMIT


def test_above_direct_limit_uses_envelope(fake_kms) -> None:
    plaintext = b"b" * (DIRECT_LIMIT + 1)
    encoded = encrypt(fake_kms, plaintext, "app")
    assert encoded.startswith(PREFIX)
    wrapped, nonce, body = parse_envelope(encoded)
    assert 1 <= len(wrapped) <= 6144
    assert len(nonce) == 12
    assert len(body) >= 17
    assert decrypt(fake_kms, encoded) == plaintext
    assert any(name == "generate_data_key" for name, _ in fake_kms.calls)


def test_round_trip_with_context(fake_kms) -> None:
    encoded = encrypt(fake_kms, b"secret", "alias/app", {"env": "prod"})
    assert decrypt(fake_kms, encoded, context={"env": "prod"}) == b"secret"
    with pytest.raises(VaultError):
        decrypt(fake_kms, encoded)


def test_envelope_round_trip_with_context(fake_kms) -> None:
    plaintext = b"e" * (DIRECT_LIMIT + 1)
    encoded = encrypt(fake_kms, plaintext, "alias/app", {"env": "prod"})
    assert encoded.startswith(PREFIX)
    assert decrypt(fake_kms, encoded, context={"env": "prod"}) == plaintext
    with pytest.raises(VaultError):
        decrypt(fake_kms, encoded)
    with pytest.raises(VaultError):
        decrypt(fake_kms, encoded, context={"env": "staging"})


def test_legacy_base64_input_decrypts(kms_stub) -> None:
    client, stubber = kms_stub
    blob = b"legacy-ciphertext"
    encoded = base64.b64encode(blob) + b"\n"
    stubber.add_response("decrypt", {"Plaintext": b"plain", "KeyId": KEY_ARN, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"}, {"CiphertextBlob": blob, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"})
    assert decrypt(client, encoded) == b"plain"
    stubber.assert_no_pending_responses()


def test_decrypt_ignores_ascii_whitespace(kms_stub) -> None:
    client, stubber = kms_stub
    blob = b"legacy-ciphertext"
    encoded = b" \n" + base64.b64encode(blob) + b" \t\r\n"
    stubber.add_response("decrypt", {"Plaintext": b"plain", "KeyId": KEY_ARN, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"}, {"CiphertextBlob": blob, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"})
    assert decrypt(client, encoded) == b"plain"


def test_decrypt_without_key_skips_describe_key(kms_stub) -> None:
    client, stubber = kms_stub
    blob = b"legacy-ciphertext"
    stubber.add_response("decrypt", {"Plaintext": b"plain", "KeyId": KEY_ARN, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"}, {"CiphertextBlob": blob, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"})
    assert decrypt(client, base64.b64encode(blob)) == b"plain"
    stubber.assert_no_pending_responses()


def test_decrypt_with_key_pins_resolved_arn(kms_stub) -> None:
    client, stubber = kms_stub
    blob = b"legacy-ciphertext"
    stubber.add_response("describe_key", {"KeyMetadata": key_metadata()}, {"KeyId": "alias/app"})
    stubber.add_response(
        "decrypt",
        {"Plaintext": b"plain", "KeyId": KEY_ARN, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"},
        {"CiphertextBlob": blob, "KeyId": KEY_ARN, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"},
    )
    assert decrypt(client, base64.b64encode(blob), "app") == b"plain"
    stubber.assert_no_pending_responses()


def test_decrypt_parses_before_describe_key() -> None:
    class Boom:
        def describe_key(self, **kwargs: object) -> dict[str, object]:
            raise AssertionError("DescribeKey must not run")

        def decrypt(self, **kwargs: object) -> dict[str, object]:
            raise AssertionError("Decrypt must not run")

    with pytest.raises(VaultError):
        decrypt(Boom(), b"kms-vault:v2:AAAA\n", "app")
    with pytest.raises(VaultError):
        decrypt(Boom(), b"not-valid-base64!!!", "app")
    with pytest.raises(VaultError):
        decrypt(Boom(), base64.b64encode(b"x" * 6145), "app")


def test_oversized_encoded_input_is_rejected_before_kms() -> None:
    class Boom:
        def describe_key(self, **kwargs: object) -> dict[str, object]:
            raise AssertionError("DescribeKey must not run")

    with pytest.raises(VaultError):
        decrypt(Boom(), b"A" * (MAX_ENCODED + 1), "app")


def test_unknown_version_is_an_error(fake_kms) -> None:
    with pytest.raises(VaultError, match="version"):
        decrypt(fake_kms, b"kms-vault:v9:abcd\n")


def test_tampered_envelope_header_nonce_and_body_fail(fake_kms) -> None:
    encoded = encrypt(fake_kms, b"c" * (DIRECT_LIMIT + 1), "app")
    wrapped, nonce, body = parse_envelope(encoded)
    header = PREFIX + base64.b64encode((len(wrapped) + 1).to_bytes(2, "big") + wrapped + nonce + body) + b"\n"
    with pytest.raises(VaultError):
        decrypt(fake_kms, header)
    bad_nonce = PREFIX + base64.b64encode(len(wrapped).to_bytes(2, "big") + wrapped + bytes([nonce[0] ^ 1]) + nonce[1:] + body) + b"\n"
    with pytest.raises(VaultError):
        decrypt(fake_kms, bad_nonce)
    bad_body = PREFIX + base64.b64encode(len(wrapped).to_bytes(2, "big") + wrapped + nonce + bytes([body[0] ^ 1]) + body[1:]) + b"\n"
    with pytest.raises(VaultError):
        decrypt(fake_kms, bad_body)


def test_param_validation_error_text_is_not_echoed() -> None:
    class Boom:
        def describe_key(self, **kwargs: object) -> dict[str, object]:
            return {"KeyMetadata": key_metadata()}

        def encrypt(self, **kwargs: object) -> dict[str, object]:
            raise ParamValidationError(report="Invalid type for parameter Plaintext, value: SUPERSECRET")

    with pytest.raises(VaultError) as caught:
        encrypt(Boom(), b"secret", "app")
    message = str(caught.value)
    assert "SUPERSECRET" not in message
    assert "Plaintext" not in message
    assert "Invalid type" not in message
    assert caught.value.__cause__ is None


def test_decrypt_returns_plaintext_exactly(fake_kms) -> None:
    encoded = encrypt(fake_kms, b"no-newline", "app")
    assert decrypt(fake_kms, encoded) == b"no-newline"


def test_unwrapped_data_key_must_be_32_bytes(fake_kms) -> None:
    encoded = encrypt(fake_kms, b"d" * (DIRECT_LIMIT + 1), "app")
    original = fake_kms.decrypt

    def short_key(**kwargs: object) -> dict[str, object]:
        response = original(**kwargs)
        response["Plaintext"] = b"too-short"
        return response

    fake_kms.decrypt = short_key  # type: ignore[method-assign]
    with pytest.raises(VaultError, match="32"):
        decrypt(fake_kms, encoded)


def test_encrypt_uses_resolved_arn_not_alias(fake_kms) -> None:
    encrypt(fake_kms, b"secret", "app")
    encrypt_calls = [payload for name, payload in fake_kms.calls if name == "encrypt"]
    assert encrypt_calls[0]["KeyId"] == KEY_ARN
    assert encrypt_calls[0]["EncryptionAlgorithm"] == "SYMMETRIC_DEFAULT"
    describe_calls = [payload for name, payload in fake_kms.calls if name == "describe_key"]
    assert describe_calls[0]["KeyId"] == "alias/app"


def _envelope_fixture() -> tuple[bytes, bytes, bytes]:
    data_key = b"k" * 32
    wrapped = b"wrapped-data-key"
    nonce, body = seal(data_key, b"f" * (DIRECT_LIMIT + 1), wrapped)
    return data_key, wrapped, wrap_envelope(wrapped, nonce, body)


def test_envelope_encrypt_stubber_omits_context(kms_stub) -> None:
    client, stubber = kms_stub
    plaintext = b"g" * (DIRECT_LIMIT + 1)
    data_key = b"k" * 32
    wrapped = b"wrapped-data-key"
    stubber.add_response("describe_key", {"KeyMetadata": key_metadata()}, {"KeyId": "alias/app"})
    stubber.add_response(
        "generate_data_key",
        {"Plaintext": data_key, "CiphertextBlob": wrapped, "KeyId": KEY_ARN},
        {"KeyId": KEY_ARN, "KeySpec": "AES_256"},
    )
    encoded = encrypt(client, plaintext, "app")
    assert encoded.startswith(PREFIX)
    parsed_wrapped, nonce, body = parse_envelope(encoded)
    assert parsed_wrapped == wrapped
    assert open_sealed(data_key, nonce, body, wrapped) == plaintext
    stubber.assert_no_pending_responses()


def test_envelope_encrypt_stubber_passes_context(kms_stub) -> None:
    client, stubber = kms_stub
    plaintext = b"h" * (DIRECT_LIMIT + 1)
    data_key = b"k" * 32
    wrapped = b"wrapped-data-key"
    stubber.add_response("describe_key", {"KeyMetadata": key_metadata()}, {"KeyId": "alias/app"})
    stubber.add_response(
        "generate_data_key",
        {"Plaintext": data_key, "CiphertextBlob": wrapped, "KeyId": KEY_ARN},
        {"KeyId": KEY_ARN, "KeySpec": "AES_256", "EncryptionContext": {"env": "prod"}},
    )
    encoded = encrypt(client, plaintext, "app", {"env": "prod"})
    assert encoded.startswith(PREFIX)
    stubber.assert_no_pending_responses()


@pytest.mark.parametrize(
    ("key", "context", "decrypt_params", "describe"),
    [
        (None, None, {"EncryptionAlgorithm": "SYMMETRIC_DEFAULT"}, False),
        (None, {"env": "prod"}, {"EncryptionAlgorithm": "SYMMETRIC_DEFAULT", "EncryptionContext": {"env": "prod"}}, False),
        ("app", None, {"KeyId": KEY_ARN, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"}, True),
        ("app", {"env": "prod"}, {"KeyId": KEY_ARN, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT", "EncryptionContext": {"env": "prod"}}, True),
    ],
)
def test_envelope_decrypt_stubber_request_shape(kms_stub, key: str | None, context: dict[str, str] | None, decrypt_params: dict[str, object], describe: bool) -> None:
    client, stubber = kms_stub
    data_key, wrapped, encoded = _envelope_fixture()
    expected = {"CiphertextBlob": wrapped, **decrypt_params}
    if describe:
        stubber.add_response("describe_key", {"KeyMetadata": key_metadata()}, {"KeyId": "alias/app"})
    stubber.add_response("decrypt", {"Plaintext": data_key, "KeyId": KEY_ARN, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"}, expected)
    assert decrypt(client, encoded, key, context) == b"f" * (DIRECT_LIMIT + 1)
    stubber.assert_no_pending_responses()
