"""Cryptographic primitives: Scrypt KDF, AES-256-GCM AEAD, AAD binding, and key verification."""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from aes_vault.config import (
    DEFAULT_KEY_LENGTH,
    DEFAULT_NONCE_LENGTH,
    DEFAULT_SALT_LENGTH,
    KdfParams,
)
from aes_vault.exceptions import ValidationError, VaultAuthError, VaultCorruptedError
from aes_vault.models import EncryptedBlob, EncryptedEntryRecord, VaultEntry

VERIFIER_CANARY = b"aes-vault:master-key-verifier:v1"


def b64_encode(raw: bytes) -> str:
    """Encode raw bytes into an ASCII base64 string."""
    return base64.b64encode(raw).decode("ascii")


def b64_decode(encoded: str, *, field_name: str = "data") -> bytes:
    """Decode strict base64 text, raising VaultCorruptedError on invalid input."""
    try:
        return base64.b64decode(encoded.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise VaultCorruptedError(f"Invalid base64 encoding for {field_name}.") from exc


def generate_salt(length: int = DEFAULT_SALT_LENGTH) -> bytes:
    """Generate a cryptographically random salt using the OS CSPRNG."""
    if length < 16:
        raise ValidationError("Salt length must be at least 16 bytes.")
    return os.urandom(length)


def generate_nonce() -> bytes:
    """Generate a fresh 96-bit (12-byte) random nonce for AES-256-GCM."""
    return os.urandom(DEFAULT_NONCE_LENGTH)


def derive_key(password: str, salt: bytes, params: KdfParams) -> bytes:
    """Derive a 256-bit encryption key from a master password using Scrypt.

    Scrypt is memory-hard (N * r * 128 bytes of RAM), making offline brute-force
    attempts on GPU/ASIC hardware dramatically more expensive than fast hashes.
    """
    if not password:
        raise ValidationError("Master password must not be empty.")
    if len(salt) < 16:
        raise ValidationError("Salt must be at least 16 bytes.")

    kdf = Scrypt(
        salt=salt,
        length=params.length,
        n=params.n,
        r=params.r,
        p=params.p,
    )
    return kdf.derive(password.encode("utf-8"))


def build_verifier_aad(vault_version: int) -> bytes:
    """Construct canonical Associated Authenticated Data for the header verifier."""
    payload = {"scope": "verifier", "v": vault_version}
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def build_entry_aad(vault_version: int, entry_id: str) -> bytes:
    """Construct canonical Associated Authenticated Data binding (vault_version, entry_id).

    Binding entry_id into AAD ensures that an attacker who swaps ciphertexts between
    two entries in the same vault (or across vault format versions) triggers an
    AES-GCM authentication failure (`InvalidTag`).
    """
    if not entry_id:
        raise ValidationError("entry_id must not be empty when building AAD.")
    payload = {"id": entry_id, "scope": "entry", "v": vault_version}
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _validate_key(key: bytes) -> None:
    if len(key) != DEFAULT_KEY_LENGTH:
        raise ValidationError(f"Expected {DEFAULT_KEY_LENGTH}-byte AES-256 key, got {len(key)}.")


def encrypt_bytes(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt bytes with AES-256-GCM using a fresh 96-bit nonce and AAD.

    Returns:
        A tuple of `(nonce, ciphertext_with_tag)`.
    """
    _validate_key(key)
    nonce = generate_nonce()
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt_bytes(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Decrypt and authenticate bytes with AES-256-GCM.

    Raises:
        cryptography.exceptions.InvalidTag: If the key, nonce, AAD, or ciphertext
            has been tampered with or does not match.
    """
    _validate_key(key)
    if len(nonce) != DEFAULT_NONCE_LENGTH:
        raise VaultCorruptedError(
            f"Invalid GCM nonce length: expected {DEFAULT_NONCE_LENGTH}, got {len(nonce)}."
        )
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, aad)


def encrypt_blob(key: bytes, plaintext: bytes, aad: bytes) -> EncryptedBlob:
    """Encrypt raw bytes into a base64-encoded EncryptedBlob."""
    nonce, ciphertext = encrypt_bytes(key, plaintext, aad)
    return EncryptedBlob(
        nonce_b64=b64_encode(nonce),
        ciphertext_b64=b64_encode(ciphertext),
    )


def decrypt_blob(key: bytes, blob: EncryptedBlob, aad: bytes, *, label: str = "blob") -> bytes:
    """Decrypt a base64-encoded EncryptedBlob, propagating InvalidTag on auth failure."""
    nonce = b64_decode(blob.nonce_b64, field_name=f"{label}.nonce_b64")
    ciphertext = b64_decode(blob.ciphertext_b64, field_name=f"{label}.ciphertext_b64")
    return decrypt_bytes(key, nonce, ciphertext, aad)


def create_verifier(key: bytes, vault_version: int) -> EncryptedBlob:
    """Encrypt a known canary value to verify master passwords on unlock."""
    aad = build_verifier_aad(vault_version)
    return encrypt_blob(key, VERIFIER_CANARY, aad)


def verify_verifier(key: bytes, verifier: EncryptedBlob, vault_version: int) -> None:
    """Verify the derived key against the stored encrypted canary.

    Raises:
        VaultAuthError: If authentication fails (wrong password or tampered header).
    """
    aad = build_verifier_aad(vault_version)
    try:
        plaintext = decrypt_blob(key, verifier, aad, label="header.verifier")
    except InvalidTag as exc:
        raise VaultAuthError("Authentication failed: invalid master password.") from exc

    if not hmac.compare_digest(plaintext, VERIFIER_CANARY):
        raise VaultAuthError("Authentication failed: verifier canary mismatch.")


def encrypt_entry(key: bytes, entry: VaultEntry, vault_version: int) -> EncryptedEntryRecord:
    """Serialize and AES-256-GCM encrypt a VaultEntry bound to its entry ID and version."""
    aad = build_entry_aad(vault_version, entry.id)
    plaintext = json.dumps(
        entry.to_payload_dict(),
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    blob = encrypt_blob(key, plaintext, aad)
    return EncryptedEntryRecord(id=entry.id, blob=blob)


def decrypt_entry(key: bytes, record: EncryptedEntryRecord, vault_version: int) -> VaultEntry:
    """Decrypt and authenticate an EncryptedEntryRecord into a VaultEntry."""
    aad = build_entry_aad(vault_version, record.id)
    try:
        plaintext = decrypt_blob(key, record.blob, aad, label=f"entry[{record.id}]")
    except InvalidTag as exc:
        raise VaultAuthError(
            f"Integrity check failed for entry {record.id!r}: ciphertext or AAD mismatch."
        ) from exc

    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultCorruptedError(f"Decrypted payload for entry {record.id!r} is invalid.") from exc

    entry = VaultEntry.from_payload_dict(payload)
    if entry.id != record.id:
        raise VaultCorruptedError(
            f"Entry ID mismatch inside decrypted payload ({entry.id!r} != {record.id!r})."
        )
    return entry
