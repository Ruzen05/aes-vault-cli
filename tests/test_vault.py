"""Unit tests for vault lifecycle, CRUD, search, atomic rekey, backups, and corruption."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aes_vault.config import FAST_KDF_PARAMS
from aes_vault.exceptions import (
    DuplicateEntryError,
    EntryNotFoundError,
    VaultAlreadyExistsError,
    VaultAuthError,
    VaultCorruptedError,
    VaultNotFoundError,
)
from aes_vault.services.vault import (
    add_entry,
    delete_entry,
    export_encrypted_backup,
    get_entry,
    get_vault_info,
    import_encrypted_backup,
    init_vault,
    list_entries,
    rekey_vault,
    search_entries,
    unlock_vault,
    update_entry,
)


def test_init_unlock_and_no_plaintext_on_disk(tmp_path: Path) -> None:
    vault_path = tmp_path / "vault.enc"
    session = init_vault(vault_path, "master-123!", kdf_params=FAST_KDF_PARAMS)

    assert vault_path.exists()
    with pytest.raises(VaultAlreadyExistsError):
        init_vault(vault_path, "master-123!", kdf_params=FAST_KDF_PARAMS)

    entry = add_entry(
        session,
        title="AWS Root Account",
        entry_type="credential",
        username="admin@example.com",
        secret="ultra-secret-aws-token",
        url="https://console.aws.amazon.com",
        tags=["Cloud", "Prod"],
        notes="MFA hardware key stored in safe",
    )
    assert entry.tags == ["cloud", "prod"]

    raw_disk = vault_path.read_text(encoding="utf-8")
    assert "ultra-secret-aws-token" not in raw_disk
    assert "AWS Root Account" not in raw_disk
    assert "admin@example.com" not in raw_disk
    assert "MFA hardware key" not in raw_disk
    assert "master-123!" not in raw_disk
    assert "<redacted>" in repr(session)

    with pytest.raises(VaultAuthError):
        unlock_vault(vault_path, "wrong-password")

    reopened = unlock_vault(vault_path, "master-123!")
    recovered = get_entry(reopened, "AWS Root Account")
    assert recovered.secret == "ultra-secret-aws-token"
    assert recovered.username == "admin@example.com"


def test_crud_search_and_tag_filtering(tmp_path: Path) -> None:
    vault_path = tmp_path / "crud.enc"
    session = init_vault(vault_path, "vault-pass", kdf_params=FAST_KDF_PARAMS)

    e1 = add_entry(
        session,
        title="GitHub",
        entry_type="credential",
        username="ruzen",
        secret="ghp_secret_1",
        tags=["dev", "git"],
        notes="Personal access token",
    )
    e2 = add_entry(
        session,
        title="Recovery Codes",
        entry_type="note",
        secret="1111-2222-3333",
        tags=["backup"],
        notes="Offline emergency codes for GitHub",
    )

    with pytest.raises(DuplicateEntryError):
        add_entry(session, title="github", secret="dup")

    assert len(list_entries(session)) == 2
    assert [e.title for e in list_entries(session, tag="DEV")] == ["GitHub"]
    assert [e.title for e in list_entries(session, entry_type="note")] == ["Recovery Codes"]

    # Lookup by ID prefix and case-insensitive title
    assert get_entry(session, e1.id[:8]).id == e1.id
    assert get_entry(session, "recovery codes").id == e2.id

    # Search across title, notes, tags
    github_matches = search_entries(session, "github")
    assert {m.title for m in github_matches} == {"GitHub", "Recovery Codes"}
    assert [m.title for m in search_entries(session, "emergency")] == ["Recovery Codes"]

    # Update entry rotates nonce and persists changes
    old_nonce = session.vault_file.entries[e1.id].blob.nonce_b64
    updated = update_entry(
        session,
        e1.id,
        secret="ghp_rotated_2",
        tags=["dev", "rotated"],
    )
    new_nonce = session.vault_file.entries[e1.id].blob.nonce_b64
    assert updated.secret == "ghp_rotated_2"
    assert updated.tags == ["dev", "rotated"]
    assert updated.created_at == e1.created_at
    assert old_nonce != new_nonce

    # Delete entry
    deleted = delete_entry(session, "Recovery Codes")
    assert deleted.id == e2.id
    assert len(list_entries(session)) == 1
    with pytest.raises(EntryNotFoundError):
        get_entry(session, e2.id)


def test_atomic_rekey_invalidates_old_password(tmp_path: Path) -> None:
    vault_path = tmp_path / "rekey.enc"
    session = init_vault(vault_path, "old-master-pw", kdf_params=FAST_KDF_PARAMS)
    add_entry(session, title="Stripe Key", secret="sk_live_999")
    add_entry(session, title="SSH Passphrase", entry_type="note", secret="ssh-pass")

    old_header = session.vault_file.header
    old_nonces = {eid: rec.blob.nonce_b64 for eid, rec in session.vault_file.entries.items()}

    rekey_vault(session, "new-master-pw")

    assert session.vault_file.header.salt_b64 != old_header.salt_b64
    assert session.vault_file.header.verifier != old_header.verifier
    for eid, rec in session.vault_file.entries.items():
        assert rec.blob.nonce_b64 != old_nonces[eid]

    with pytest.raises(VaultAuthError):
        unlock_vault(vault_path, "old-master-pw")

    new_session = unlock_vault(vault_path, "new-master-pw")
    assert get_entry(new_session, "Stripe Key").secret == "sk_live_999"
    assert get_entry(new_session, "SSH Passphrase").secret == "ssh-pass"


def test_encrypted_backup_export_and_import(tmp_path: Path) -> None:
    src_vault = tmp_path / "src.enc"
    backup_file = tmp_path / "backup.enc"
    restored_vault = tmp_path / "restored.enc"

    session = init_vault(src_vault, "primary-pw", kdf_params=FAST_KDF_PARAMS)
    add_entry(session, title="Database", username="postgres", secret="pg-secret")

    export_encrypted_backup(session, backup_file, backup_password="backup-only-pw")
    assert backup_file.exists()
    assert "pg-secret" not in backup_file.read_text(encoding="utf-8")

    with pytest.raises(VaultAuthError):
        import_encrypted_backup(backup_file, restored_vault, "wrong-pw")
    assert not restored_vault.exists()

    imported = import_encrypted_backup(backup_file, restored_vault, "backup-only-pw")
    assert get_entry(imported, "Database").secret == "pg-secret"

    info = get_vault_info(restored_vault)
    assert info.entry_count == 1
    assert info.cipher == "AES-256-GCM"
    assert info.kdf == "scrypt"


def test_corrupted_and_missing_vault_handling(tmp_path: Path) -> None:
    missing = tmp_path / "missing.enc"
    with pytest.raises(VaultNotFoundError):
        unlock_vault(missing, "pw")

    bad_json = tmp_path / "bad.enc"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(VaultCorruptedError):
        unlock_vault(bad_json, "pw")

    vault_path = tmp_path / "valid.enc"
    init_vault(vault_path, "pw", kdf_params=FAST_KDF_PARAMS)
    payload = json.loads(vault_path.read_text(encoding="utf-8"))
    payload["header"]["version"] = 99
    vault_path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(VaultCorruptedError):
        unlock_vault(vault_path, "pw")
