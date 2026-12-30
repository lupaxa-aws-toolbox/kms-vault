"""Key normalisation, resolution, and listing."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from botocore.exceptions import ClientError

from lupaxa.kms_vault.errors import VaultError
from lupaxa.kms_vault.keys import list_keys, normalise_key, resolve_key

ACCOUNT = "123456789012"
REGION = "us-east-1"
KEY_ID = "1234abcd-12ab-34cd-56ef-1234567890ab"
KEY_ARN = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{KEY_ID}"
OTHER_KEY_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
OTHER_KEY_ARN = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/{OTHER_KEY_ID}"


def key_metadata(
    *,
    key_id: str = KEY_ID,
    arn: str = KEY_ARN,
    key_manager: str = "CUSTOMER",
    key_state: str = "Enabled",
    key_usage: str = "ENCRYPT_DECRYPT",
    key_spec: str = "SYMMETRIC_DEFAULT",
) -> dict[str, object]:
    return {
        "AWSAccountId": ACCOUNT,
        "KeyId": key_id,
        "Arn": arn,
        "CreationDate": datetime(2026, 1, 1, tzinfo=UTC),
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


def test_short_name_becomes_alias() -> None:
    assert normalise_key("app") == "alias/app"


def test_alias_prefix_is_kept() -> None:
    assert normalise_key("alias/app") == "alias/app"


def test_uuid_key_id_is_kept() -> None:
    assert normalise_key(KEY_ID) == KEY_ID


def test_multi_region_key_id_is_kept() -> None:
    value = "mrk-1234567890abcdef1234567890abcdef"
    assert normalise_key(value) == value


def test_key_arn_is_kept() -> None:
    assert normalise_key(KEY_ARN) == KEY_ARN


def test_alias_arn_is_kept() -> None:
    arn = "arn:aws:kms:us-east-1:123456789012:alias/app"
    assert normalise_key(arn) == arn


def test_uuid_shaped_alias_needs_prefix() -> None:
    assert normalise_key(f"alias/{KEY_ID}") == f"alias/{KEY_ID}"
    assert normalise_key(KEY_ID) == KEY_ID


@pytest.mark.parametrize("value", ["", "alias/", "alias/app!", "app!", "alias/app name"])
def test_empty_and_invalid_alias_characters_are_rejected(value: str) -> None:
    with pytest.raises(VaultError):
        normalise_key(value)


def test_overlong_alias_has_its_own_message() -> None:
    with pytest.raises(VaultError, match="too long"):
        normalise_key("alias/" + ("a" * 251))


@pytest.mark.parametrize("value", ["alias/aws/s3", "aws/s3", "arn:aws:kms:us-east-1:123456789012:alias/aws/s3"])
def test_aws_managed_aliases_are_rejected_before_kms(value: str) -> None:
    with pytest.raises(VaultError, match="alias/aws"):
        normalise_key(value)


def test_non_kms_arn_is_rejected() -> None:
    with pytest.raises(VaultError):
        normalise_key("arn:aws:s3:::bucket")


def test_app_resolves_only_alias_app(kms_stub) -> None:
    client, stubber = kms_stub
    stubber.add_response("describe_key", {"KeyMetadata": key_metadata()}, {"KeyId": "alias/app"})
    resolved = resolve_key(client, "app")
    assert resolved.key_id == KEY_ID
    assert resolved.arn == KEY_ARN
    stubber.assert_no_pending_responses()


def test_unknown_key_is_not_found(kms_stub) -> None:
    client, stubber = kms_stub
    stubber.add_client_error("describe_key", service_error_code="NotFoundException", expected_params={"KeyId": "alias/missing"})
    with pytest.raises(VaultError, match="not found"):
        resolve_key(client, "missing")
    stubber.assert_no_pending_responses()


@pytest.mark.parametrize(
    ("field", "value", "needle"),
    [
        ("key_manager", "AWS", "CUSTOMER"),
        ("key_state", "Disabled", "Enabled"),
        ("key_usage", "SIGN_VERIFY", "ENCRYPT_DECRYPT"),
        ("key_spec", "RSA_2048", "SYMMETRIC_DEFAULT"),
    ],
)
def test_unusable_key_property_names_the_reason(kms_stub, field: str, value: str, needle: str) -> None:
    client, stubber = kms_stub
    stubber.add_response("describe_key", {"KeyMetadata": key_metadata(**{field: value})}, {"KeyId": "alias/app"})
    with pytest.raises(VaultError, match=needle):
        resolve_key(client, "app")


def test_list_pages_aliases_and_sorts_usable_keys(kms_stub) -> None:
    client, stubber = kms_stub
    stubber.add_response(
        "list_aliases",
        {
            "Aliases": [
                {"AliasName": "alias/zeta", "TargetKeyId": KEY_ID},
                {"AliasName": "alias/aws/s3", "TargetKeyId": KEY_ID},
                {"AliasName": "alias/pending"},
            ],
            "Truncated": True,
            "NextMarker": "page-2",
        },
        {},
    )
    stubber.add_response(
        "list_aliases",
        {"Aliases": [{"AliasName": "alias/app", "TargetKeyId": KEY_ID}, {"AliasName": "alias/other", "TargetKeyId": OTHER_KEY_ID}], "Truncated": False},
        {"Marker": "page-2"},
    )
    stubber.add_response("describe_key", {"KeyMetadata": key_metadata()}, {"KeyId": KEY_ID})
    stubber.add_response("describe_key", {"KeyMetadata": key_metadata(key_id=OTHER_KEY_ID, arn=OTHER_KEY_ARN)}, {"KeyId": OTHER_KEY_ID})
    listing = list_keys(client)
    assert [item.alias for item in listing.keys] == ["alias/app", "alias/other", "alias/zeta"]
    assert [item.key_id for item in listing.keys] == [KEY_ID, OTHER_KEY_ID, KEY_ID]
    assert listing.warnings == ()
    stubber.assert_no_pending_responses()


def test_denied_key_is_skipped_with_a_warning(kms_stub) -> None:
    client, stubber = kms_stub
    stubber.add_response(
        "list_aliases",
        {"Aliases": [{"AliasName": "alias/app", "TargetKeyId": KEY_ID}, {"AliasName": "alias/secret", "TargetKeyId": OTHER_KEY_ID}], "Truncated": False},
        {},
    )
    stubber.add_response("describe_key", {"KeyMetadata": key_metadata()}, {"KeyId": KEY_ID})
    stubber.add_client_error("describe_key", service_error_code="AccessDeniedException", expected_params={"KeyId": OTHER_KEY_ID})
    listing = list_keys(client)
    assert [item.alias for item in listing.keys] == ["alias/app"]
    assert listing.warnings
    assert OTHER_KEY_ID in listing.warnings[0] or "alias/secret" in listing.warnings[0]
    stubber.assert_no_pending_responses()


def test_missing_key_while_listing_is_skipped_with_a_warning(kms_stub) -> None:
    client, stubber = kms_stub
    stubber.add_response("list_aliases", {"Aliases": [{"AliasName": "alias/gone", "TargetKeyId": OTHER_KEY_ID}], "Truncated": False}, {})
    stubber.add_client_error("describe_key", service_error_code="NotFoundException", expected_params={"KeyId": OTHER_KEY_ID})
    listing = list_keys(client)
    assert listing.keys == ()
    assert listing.warnings
    stubber.assert_no_pending_responses()


def test_unusable_listed_key_is_omitted_without_failing(fake_kms) -> None:
    fake_kms.add_key(OTHER_KEY_ID, OTHER_KEY_ARN, key_state="Disabled")
    fake_kms.add_alias("alias/disabled", OTHER_KEY_ID)
    listing = list_keys(fake_kms)
    aliases = [item.alias for item in listing.keys]
    assert "alias/app" in aliases
    assert "alias/application" in aliases
    assert "alias/disabled" not in aliases
    assert "alias/aws/s3" not in aliases
    assert "alias/pending" not in aliases


def test_list_pagination_with_fake_client(fake_kms) -> None:
    fake_kms.page_size = 1
    listing = list_keys(fake_kms)
    aliases = [item.alias for item in listing.keys]
    assert aliases == sorted(aliases)
    assert "alias/app" in aliases
    assert sum(1 for name, _ in fake_kms.calls if name == "list_aliases") > 1
    describe_ids = [payload["KeyId"] for name, payload in fake_kms.calls if name == "describe_key"]
    assert describe_ids.count(KEY_ID) == 1


def test_unexpected_describe_error_fails_listing(kms_stub) -> None:
    client, stubber = kms_stub
    stubber.add_response("list_aliases", {"Aliases": [{"AliasName": "alias/app", "TargetKeyId": KEY_ID}], "Truncated": False}, {})
    stubber.add_client_error("describe_key", service_error_code="KMSInternalException", expected_params={"KeyId": KEY_ID})
    with pytest.raises(VaultError):
        list_keys(client)


def test_list_aliases_error_fails_listing(kms_stub) -> None:
    client, stubber = kms_stub
    stubber.add_client_error("list_aliases", service_error_code="KMSInternalException", expected_params={})
    with pytest.raises(VaultError):
        list_keys(client)


def test_resolve_translates_client_error() -> None:
    class Boom:
        def describe_key(self, **kwargs: object) -> dict[str, object]:
            raise ClientError({"Error": {"Code": "KMSInternalException", "Message": "boom"}}, "DescribeKey")

    with pytest.raises(VaultError):
        resolve_key(Boom(), "app")
