"""aes-vault-cli: Educational, production-grade encrypted local vault."""

from aes_vault.config import FAST_KDF_PARAMS, KdfParams, VaultConfig
from aes_vault.exceptions import (
    DuplicateEntryError,
    EntryNotFoundError,
    ValidationError,
    VaultAlreadyExistsError,
    VaultAuthError,
    VaultCorruptedError,
    VaultError,
    VaultNotFoundError,
)
from aes_vault.models import (
    EncryptedBlob,
    EncryptedEntryRecord,
    EntryType,
    VaultEntry,
    VaultFile,
    VaultHeader,
    VaultInfo,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "FAST_KDF_PARAMS",
    "KdfParams",
    "VaultConfig",
    "DuplicateEntryError",
    "EntryNotFoundError",
    "ValidationError",
    "VaultAlreadyExistsError",
    "VaultAuthError",
    "VaultCorruptedError",
    "VaultError",
    "VaultNotFoundError",
    "EncryptedBlob",
    "EncryptedEntryRecord",
    "EntryType",
    "VaultEntry",
    "VaultFile",
    "VaultHeader",
    "VaultInfo",
]
