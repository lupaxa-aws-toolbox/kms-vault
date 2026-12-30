"""Vault errors and botocore translation."""

from __future__ import annotations

from typing import NoReturn

from botocore.exceptions import BotoCoreError, ClientError, NoRegionError, ParamValidationError

_PARAM_VALIDATION = "invalid request parameters"
_NO_REGION = "no AWS region configured; pass --region"


class VaultError(Exception):
    """Expected kms-vault failure."""


def translate_error(error: BaseException) -> VaultError:
    """Return a VaultError that never echoes ParamValidationError text."""
    if isinstance(error, VaultError):
        return error
    if isinstance(error, ParamValidationError):
        return VaultError(_PARAM_VALIDATION)
    if isinstance(error, NoRegionError):
        return VaultError(_NO_REGION)
    if isinstance(error, ClientError):
        details = error.response.get("Error", {})
        code = str(details.get("Code", "") or "")
        message = str(details.get("Message", "") or "")
        if code in {"NotFoundException", "NotFound"}:
            return VaultError("key not found")
        if code and message:
            return VaultError(f"{code}: {message}")
        if code:
            return VaultError(code)
        if message:
            return VaultError(message)
        return VaultError("AWS request failed")
    if isinstance(error, BotoCoreError):
        text = str(error).strip()
        return VaultError(text or "AWS request failed")
    text = str(error).strip()
    return VaultError(text or "unexpected error")


def raise_translated(error: BaseException) -> NoReturn:
    """Raise VaultError. ParamValidationError is not chained, so its text cannot leak."""
    translated = translate_error(error)
    if isinstance(error, ParamValidationError):
        raise translated from None
    raise translated from error
