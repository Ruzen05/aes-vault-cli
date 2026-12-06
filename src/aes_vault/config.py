"""Configuration constants and typed settings for aes-vault-cli."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aes_vault.exceptions import ValidationError

VAULT_FORMAT_VERSION = 1
DEFAULT_CIPHER_NAME = "AES-256-GCM"
DEFAULT_KDF_NAME = "scrypt"
DEFAULT_SALT_LENGTH = 16
DEFAULT_NONCE_LENGTH = 12
DEFAULT_KEY_LENGTH = 32
DEFAULT_VAULT_DIR_NAME = ".aes-vault"
DEFAULT_VAULT_FILE_NAME = "vault.enc"
DEFAULT_PASSWORD_ENV_VAR = "AES_VAULT_MASTER_PASSWORD"
DEFAULT_VAULT_PATH_ENV_VAR = "AES_VAULT_PATH"


def default_vault_path() -> Path:
    """Return the default vault file path, honoring AES_VAULT_PATH if set."""
    env_path = os.environ.get(DEFAULT_VAULT_PATH_ENV_VAR)
    if env_path:
        return Path(env_path).expanduser()
    return Path.home() / DEFAULT_VAULT_DIR_NAME / DEFAULT_VAULT_FILE_NAME


@dataclass(frozen=True, slots=True)
class KdfParams:
    """Parameters for the Scrypt key derivation function.

    Attributes:
        n: CPU/memory cost parameter (must be a power of 2 greater than 1).
        r: Block size parameter.
        p: Parallelization parameter.
        length: Derived key length in bytes (32 bytes = 256-bit AES key).
        salt_length: Random salt length in bytes.
    """

    n: int = 2**15
    r: int = 8
    p: int = 1
    length: int = DEFAULT_KEY_LENGTH
    salt_length: int = DEFAULT_SALT_LENGTH

    def __post_init__(self) -> None:
        if self.n <= 1 or (self.n & (self.n - 1)) != 0:
            raise ValidationError("Scrypt cost parameter 'n' must be a power of 2 greater than 1.")
        if self.r < 1:
            raise ValidationError("Scrypt block size 'r' must be >= 1.")
        if self.p < 1:
            raise ValidationError("Scrypt parallelization 'p' must be >= 1.")
        if self.length != DEFAULT_KEY_LENGTH:
            raise ValidationError("AES-256-GCM requires a 32-byte (256-bit) derived key.")
        if self.salt_length < 16:
            raise ValidationError("Salt length must be at least 16 bytes (128 bits).")

    def to_dict(self) -> dict[str, int]:
        """Serialize parameters into a JSON-compatible dictionary."""
        return {
            "n": self.n,
            "r": self.r,
            "p": self.p,
            "length": self.length,
            "salt_length": self.salt_length,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> KdfParams:
        """Deserialize parameters from a mapping, raising ValidationError on invalid fields."""
        try:
            return cls(
                n=int(data["n"]),
                r=int(data["r"]),
                p=int(data["p"]),
                length=int(data.get("length", DEFAULT_KEY_LENGTH)),
                salt_length=int(data.get("salt_length", DEFAULT_SALT_LENGTH)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValidationError(f"Invalid KDF parameters: {exc}") from exc


# Lightweight parameters intended exclusively for fast unit tests.
FAST_KDF_PARAMS = KdfParams(n=2**10, r=8, p=1, length=DEFAULT_KEY_LENGTH, salt_length=16)


@dataclass(frozen=True, slots=True)
class VaultConfig:
    """Runtime configuration for opening and persisting a vault."""

    vault_path: Path = field(default_factory=default_vault_path)
    kdf_params: KdfParams = field(default_factory=KdfParams)
    format_version: int = VAULT_FORMAT_VERSION
    password_env_var: str = DEFAULT_PASSWORD_ENV_VAR
