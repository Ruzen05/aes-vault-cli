"""Typed exception hierarchy for aes-vault-cli."""


class VaultError(Exception):
    """Base exception for all vault errors."""


class VaultAlreadyExistsError(VaultError):
    """Raised when initializing a vault at a path that already exists."""


class VaultNotFoundError(VaultError):
    """Raised when the target vault file does not exist."""


class VaultAuthError(VaultError):
    """Raised when master password authentication or AEAD tag verification fails."""


class VaultCorruptedError(VaultError):
    """Raised when a vault file is malformed, truncated, or uses an invalid schema."""


class EntryNotFoundError(VaultError):
    """Raised when an entry lookup by ID or title matches no record."""


class DuplicateEntryError(VaultError):
    """Raised when creating or renaming an entry conflicts with an existing title or ID."""


class ValidationError(VaultError):
    """Raised when input parameters or cryptographic arguments fail validation."""
