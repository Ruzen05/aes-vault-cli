"""Typed domain models and serialization helpers for aes-vault-cli."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from aes_vault.config import DEFAULT_CIPHER_NAME, DEFAULT_KDF_NAME, VAULT_FORMAT_VERSION, KdfParams
from aes_vault.exceptions import ValidationError, VaultCorruptedError

EntryType = Literal["note", "credential"]
VALID_ENTRY_TYPES: tuple[EntryType, ...] = ("note", "credential")


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).isoformat()


def normalize_tags(tags: list[str] | None) -> list[str]:
    """Deduplicate, strip, and lowercase tags while preserving order."""
    if not tags:
        return []
    seen: set[str] = set()
    normalized: list[str] = []
    for raw in tags:
        tag = raw.strip().lower()
        if tag and tag not in seen:
            seen.add(tag)
            normalized.append(tag)
    return normalized


@dataclass(slots=True)
class VaultEntry:
    """Decrypted vault entry representing a credential or secure note.

    Note:
        `__repr__` intentionally redacts `secret` so plaintext secrets do not
        accidentally appear in logs, tracebacks, or debug output.
    """

    title: str
    entry_type: EntryType = "credential"
    username: str = ""
    secret: str = ""
    url: str = ""
    tags: list[str] = field(default_factory=list)
    notes: str = ""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        self.title = self.title.strip()
        if not self.title:
            raise ValidationError("Entry title must not be empty.")
        if self.entry_type not in VALID_ENTRY_TYPES:
            raise ValidationError(
                f"Invalid entry_type {self.entry_type!r}; expected one of {VALID_ENTRY_TYPES}."
            )
        if not self.id or not self.id.strip():
            raise ValidationError("Entry id must not be empty.")
        self.id = self.id.strip()
        self.tags = normalize_tags(self.tags)

    def __repr__(self) -> str:
        secret_display = "<redacted>" if self.secret else "<empty>"
        return (
            f"VaultEntry(id={self.id!r}, title={self.title!r}, "
            f"entry_type={self.entry_type!r}, username={self.username!r}, "
            f"secret={secret_display}, tags={self.tags!r})"
        )

    def to_payload_dict(self) -> dict[str, Any]:
        """Serialize the sensitive payload fields for AEAD encryption."""
        return {
            "id": self.id,
            "title": self.title,
            "entry_type": self.entry_type,
            "username": self.username,
            "secret": self.secret,
            "url": self.url,
            "tags": list(self.tags),
            "notes": self.notes,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_payload_dict(cls, data: dict[str, Any]) -> VaultEntry:
        """Reconstruct a VaultEntry from a decrypted payload mapping."""
        try:
            entry_type = data["entry_type"]
            if entry_type not in VALID_ENTRY_TYPES:
                raise VaultCorruptedError(
                    f"Invalid entry_type in decrypted payload: {entry_type!r}"
                )
            return cls(
                id=str(data["id"]),
                title=str(data["title"]),
                entry_type=entry_type,
                username=str(data.get("username", "")),
                secret=str(data.get("secret", "")),
                url=str(data.get("url", "")),
                tags=[str(t) for t in data.get("tags", [])],
                notes=str(data.get("notes", "")),
                created_at=str(data["created_at"]),
                updated_at=str(data["updated_at"]),
            )
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            raise VaultCorruptedError(f"Malformed decrypted entry payload: {exc}") from exc


@dataclass(frozen=True, slots=True)
class EncryptedBlob:
    """Base64-encoded AES-256-GCM nonce and ciphertext (including 16-byte auth tag)."""

    nonce_b64: str
    ciphertext_b64: str

    def to_dict(self) -> dict[str, str]:
        """Serialize to JSON-compatible dict."""
        return {
            "nonce_b64": self.nonce_b64,
            "ciphertext_b64": self.ciphertext_b64,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EncryptedBlob:
        """Deserialize from dict, validating required string fields."""
        try:
            nonce_b64 = data["nonce_b64"]
            ciphertext_b64 = data["ciphertext_b64"]
            if not isinstance(nonce_b64, str) or not isinstance(ciphertext_b64, str):
                raise TypeError("nonce_b64 and ciphertext_b64 must be strings")
            return cls(nonce_b64=nonce_b64, ciphertext_b64=ciphertext_b64)
        except (KeyError, TypeError) as exc:
            raise VaultCorruptedError(f"Malformed encrypted blob: {exc}") from exc


@dataclass(frozen=True, slots=True)
class VaultHeader:
    """Authenticated metadata header stored at the top of a vault file."""

    version: int
    kdf: str
    kdf_params: KdfParams
    salt_b64: str
    verifier: EncryptedBlob
    cipher: str = DEFAULT_CIPHER_NAME
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        """Serialize header to a JSON-compatible dictionary."""
        return {
            "version": self.version,
            "cipher": self.cipher,
            "kdf": self.kdf,
            "kdf_params": self.kdf_params.to_dict(),
            "salt_b64": self.salt_b64,
            "verifier": self.verifier.to_dict(),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VaultHeader:
        """Deserialize and validate a VaultHeader from a dictionary."""
        try:
            version = int(data["version"])
            if version != VAULT_FORMAT_VERSION:
                raise VaultCorruptedError(f"Unsupported vault format version: {version}")
            kdf = str(data["kdf"])
            if kdf != DEFAULT_KDF_NAME:
                raise VaultCorruptedError(f"Unsupported KDF algorithm: {kdf!r}")
            cipher = str(data.get("cipher", DEFAULT_CIPHER_NAME))
            if cipher != DEFAULT_CIPHER_NAME:
                raise VaultCorruptedError(f"Unsupported cipher algorithm: {cipher!r}")
            kdf_params = KdfParams.from_dict(data["kdf_params"])
            salt_b64 = data["salt_b64"]
            if not isinstance(salt_b64, str) or not salt_b64:
                raise VaultCorruptedError("Missing or invalid salt_b64 in vault header.")
            verifier = EncryptedBlob.from_dict(data["verifier"])
            return cls(
                version=version,
                cipher=cipher,
                kdf=kdf,
                kdf_params=kdf_params,
                salt_b64=salt_b64,
                verifier=verifier,
                created_at=str(data.get("created_at", "")),
                updated_at=str(data.get("updated_at", "")),
            )
        except VaultCorruptedError:
            raise
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            raise VaultCorruptedError(f"Malformed vault header: {exc}") from exc


@dataclass(frozen=True, slots=True)
class EncryptedEntryRecord:
    """On-disk representation of an individually AES-256-GCM encrypted entry."""

    id: str
    blob: EncryptedBlob

    def to_dict(self) -> dict[str, Any]:
        """Serialize encrypted entry record to a dictionary."""
        return {
            "id": self.id,
            "nonce_b64": self.blob.nonce_b64,
            "ciphertext_b64": self.blob.ciphertext_b64,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EncryptedEntryRecord:
        """Deserialize and validate an encrypted entry record."""
        try:
            entry_id = data["id"]
            if not isinstance(entry_id, str) or not entry_id.strip():
                raise VaultCorruptedError("Entry record missing valid 'id'.")
            blob = EncryptedBlob.from_dict(data)
            return cls(id=entry_id, blob=blob)
        except VaultCorruptedError:
            raise
        except (KeyError, TypeError) as exc:
            raise VaultCorruptedError(f"Malformed encrypted entry record: {exc}") from exc


@dataclass(slots=True)
class VaultFile:
    """Complete serialized vault envelope persisted to disk."""

    header: VaultHeader
    entries: dict[str, EncryptedEntryRecord] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize full vault envelope to JSON-compatible dictionary."""
        return {
            "header": self.header.to_dict(),
            "entries": [record.to_dict() for record in self.entries.values()],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VaultFile:
        """Deserialize and validate a complete vault envelope."""
        if not isinstance(data, dict):
            raise VaultCorruptedError("Vault file root must be a JSON object.")
        if "header" not in data or "entries" not in data:
            raise VaultCorruptedError("Vault file must contain 'header' and 'entries'.")
        header = VaultHeader.from_dict(data["header"])
        raw_entries = data["entries"]
        if not isinstance(raw_entries, list):
            raise VaultCorruptedError("Vault 'entries' field must be a list.")
        entries: dict[str, EncryptedEntryRecord] = {}
        for item in raw_entries:
            record = EncryptedEntryRecord.from_dict(item)
            if record.id in entries:
                raise VaultCorruptedError(f"Duplicate entry id in vault file: {record.id!r}")
            entries[record.id] = record
        return cls(header=header, entries=entries)


@dataclass(frozen=True, slots=True)
class VaultInfo:
    """Non-sensitive summary of a vault's cryptographic parameters and size."""

    vault_path: str
    version: int
    cipher: str
    kdf: str
    kdf_params: KdfParams
    entry_count: int
    created_at: str
    updated_at: str
