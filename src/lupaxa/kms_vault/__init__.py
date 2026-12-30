"""Encrypt and decrypt data with AWS KMS."""

from .errors import VaultError
from .keys import KeyListing, KmsKey, list_keys, normalise_key, resolve_key
from .vault import DIRECT_LIMIT, MAX_ENCODED, MAX_PLAINTEXT, create_client, decrypt, encrypt
from .version import __version__, get_version

__all__ = [
    "DIRECT_LIMIT",
    "MAX_ENCODED",
    "MAX_PLAINTEXT",
    "KeyListing",
    "KmsKey",
    "VaultError",
    "__version__",
    "create_client",
    "decrypt",
    "encrypt",
    "get_version",
    "list_keys",
    "normalise_key",
    "resolve_key",
]
