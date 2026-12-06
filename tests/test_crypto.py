"""Unit tests for Scrypt KDF, AES-256-GCM AEAD, AAD binding, and password generation."""

from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidTag

from aes_vault.config import FAST_KDF_PARAMS, VAULT_FORMAT_VERSION
from aes_vault.exceptions import ValidationError, VaultAuthError, VaultCorruptedError
from aes_vault.models import EncryptedBlob, EncryptedEntryRecord, VaultEntry
from aes_vault.services.crypto import (
    b64_decode,
    b64_encode,
    build_entry_aad,
    create_verifier,
    decrypt_bytes,
    decrypt_entry,
    derive_key,
    encrypt_bytes,
    encrypt_entry,
    generate_salt,
    verify_verifier,
)
from aes_vault.services.pwgen import (
    AMBIGUOUS_CHARS,
    SYMBOLS,
    generate_passphrase,
    generate_password,
)


def test_derive_key_determinism_and_uniqueness() -> None:
    salt1 = generate_salt(16)
    salt2 = generate_salt(16)

    key1a = derive_key("correct-horse-battery-staple", salt1, FAST_KDF_PARAMS)
    key1b = derive_key("correct-horse-battery-staple", salt1, FAST_KDF_PARAMS)
    key_diff_salt = derive_key("correct-horse-battery-staple", salt2, FAST_KDF_PARAMS)
    key_diff_pw = derive_key("wrong-password", salt1, FAST_KDF_PARAMS)

    assert len(key1a) == 32
    assert key1a == key1b
    assert key1a != key_diff_salt
    assert key1a != key_diff_pw


def test_encrypt_decrypt_bytes_roundtrip() -> None:
    key = derive_key("master-pw", generate_salt(), FAST_KDF_PARAMS)
    aad = build_entry_aad(VAULT_FORMAT_VERSION, "entry-123")
    plaintext = b"super-secret-payload"

    nonce, ciphertext = encrypt_bytes(key, plaintext, aad)
    assert len(nonce) == 12
    assert ciphertext != plaintext

    recovered = decrypt_bytes(key, nonce, ciphertext, aad)
    assert recovered == plaintext


def test_wrong_key_raises_invalid_tag_and_vault_auth_error() -> None:
    salt = generate_salt()
    right_key = derive_key("right-password", salt, FAST_KDF_PARAMS)
    wrong_key = derive_key("wrong-password", salt, FAST_KDF_PARAMS)

    aad = build_entry_aad(VAULT_FORMAT_VERSION, "entry-1")
    nonce, ciphertext = encrypt_bytes(right_key, b"secret-data", aad)

    with pytest.raises(InvalidTag):
        decrypt_bytes(wrong_key, nonce, ciphertext, aad)

    verifier = create_verifier(right_key, VAULT_FORMAT_VERSION)
    verify_verifier(right_key, verifier, VAULT_FORMAT_VERSION)
    with pytest.raises(VaultAuthError):
        verify_verifier(wrong_key, verifier, VAULT_FORMAT_VERSION)


def test_tampered_ciphertext_fails_authentication() -> None:
    key = derive_key("master-pw", generate_salt(), FAST_KDF_PARAMS)
    aad = build_entry_aad(VAULT_FORMAT_VERSION, "entry-tamper")
    nonce, ciphertext = encrypt_bytes(key, b"sensitive-token", aad)

    tampered = bytearray(ciphertext)
    tampered[0] ^= 0xFF

    with pytest.raises(InvalidTag):
        decrypt_bytes(key, nonce, bytes(tampered), aad)


def test_tampered_aad_and_entry_swap_fail_authentication() -> None:
    key = derive_key("master-pw", generate_salt(), FAST_KDF_PARAMS)
    aad_a = build_entry_aad(VAULT_FORMAT_VERSION, "entry-a")
    aad_b = build_entry_aad(VAULT_FORMAT_VERSION, "entry-b")
    aad_v2 = build_entry_aad(2, "entry-a")

    nonce, ciphertext = encrypt_bytes(key, b"alpha-secret", aad_a)

    with pytest.raises(InvalidTag):
        decrypt_bytes(key, nonce, ciphertext, aad_b)

    with pytest.raises(InvalidTag):
        decrypt_bytes(key, nonce, ciphertext, aad_v2)

    # Full entry-level swap test: moving entry A's ciphertext under entry B's ID must fail.
    entry_a = VaultEntry(id="entry-a", title="GitHub", secret="ghp_abc123")
    record_a = encrypt_entry(key, entry_a, VAULT_FORMAT_VERSION)
    swapped_record = EncryptedEntryRecord(id="entry-b", blob=record_a.blob)

    with pytest.raises(VaultAuthError):
        decrypt_entry(key, swapped_record, VAULT_FORMAT_VERSION)


def test_unique_nonces_across_encryptions() -> None:
    key = derive_key("master-pw", generate_salt(), FAST_KDF_PARAMS)
    entry = VaultEntry(id="same-id", title="API Key", secret="identical-secret")

    nonces = {encrypt_entry(key, entry, VAULT_FORMAT_VERSION).blob.nonce_b64 for _ in range(50)}
    assert len(nonces) == 50


def test_entry_repr_redacts_secret_and_validates_fields() -> None:
    entry = VaultEntry(title="Prod DB", secret="do-not-leak-me", tags=["Prod", " db ", "prod"])
    assert "do-not-leak-me" not in repr(entry)
    assert "<redacted>" in repr(entry)
    assert entry.tags == ["prod", "db"]

    with pytest.raises(ValidationError):
        VaultEntry(title="   ")


def test_invalid_base64_and_nonce_length_raise_corrupted() -> None:
    key = derive_key("master-pw", generate_salt(), FAST_KDF_PARAMS)
    bad_blob = EncryptedBlob(nonce_b64="not-valid-base64!!!", ciphertext_b64=b64_encode(b"abc"))

    with pytest.raises(VaultCorruptedError):
        b64_decode(bad_blob.nonce_b64, field_name="nonce")

    short_nonce = b"short"
    with pytest.raises(VaultCorruptedError):
        decrypt_bytes(key, short_nonce, b"0" * 32, b"aad")


def test_password_and_passphrase_generators() -> None:
    pw = generate_password(length=24, exclude_ambiguous=True)
    assert len(pw) == 24
    assert any(c.isupper() for c in pw)
    assert any(c.islower() for c in pw)
    assert any(c.isdigit() for c in pw)
    assert any(c in SYMBOLS for c in pw)
    assert not any(c in AMBIGUOUS_CHARS for c in pw)

    phrase = generate_passphrase(words=6, separator="_", capitalize=True)
    parts = phrase.split("_")
    assert len(parts) == 6
    assert all(part[0].isupper() for part in parts)

    with pytest.raises(ValidationError):
        generate_password(
            length=12,
            use_upper=False,
            use_lower=False,
            use_digits=False,
            use_symbols=False,
        )

    with pytest.raises(ValidationError):
        generate_passphrase(words=2)
