"""Encrypted vault store lifecycle, CRUD operations, search, rekey, and backups."""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from aes_vault.config import (
    DEFAULT_CIPHER_NAME,
    DEFAULT_KDF_NAME,
    VAULT_FORMAT_VERSION,
    KdfParams,
)
from aes_vault.exceptions import (
    DuplicateEntryError,
    EntryNotFoundError,
    ValidationError,
    VaultAlreadyExistsError,
    VaultCorruptedError,
    VaultNotFoundError,
)
from aes_vault.models import (
    EntryType,
    VaultEntry,
    VaultFile,
    VaultHeader,
    VaultInfo,
    normalize_tags,
    utc_now_iso,
)
from aes_vault.services.crypto import (
    b64_decode,
    b64_encode,
    create_verifier,
    decrypt_entry,
    derive_key,
    encrypt_entry,
    generate_salt,
    verify_verifier,
)


@dataclass(slots=True)
class VaultSession:
    """In-memory unlocked vault session holding the derived 256-bit key.

    Note:
        `__repr__` intentionally omits the raw encryption key.
    """

    vault_path: Path
    key: bytes
    vault_file: VaultFile

    def __repr__(self) -> str:
        return (
            f"VaultSession(vault_path={str(self.vault_path)!r}, "
            f"entries={len(self.vault_file.entries)}, key=<redacted>)"
        )

    def lock(self) -> None:
        """Clear sensitive key material reference from the session."""
        self.key = b""


def _chmod_restrictive(path: Path, mode: int = 0o600) -> None:
    """Apply restrictive file permissions (effective 0o600 on POSIX)."""
    # Windows ACLs differ from POSIX mode bits; best-effort fallback.
    with contextlib.suppress(OSError):
        os.chmod(path, mode)


def _write_vault_atomic(path: Path, vault_file: VaultFile) -> None:
    """Atomically write the vault JSON file via temp-file + fsync + os.replace."""
    resolved = path.expanduser()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    _chmod_restrictive(resolved.parent, 0o700)

    serialized = json.dumps(vault_file.to_dict(), indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=".vault-",
        suffix=".tmp",
        dir=str(resolved.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        _chmod_restrictive(tmp_path, 0o600)
        os.replace(tmp_path, resolved)
        _chmod_restrictive(resolved, 0o600)
    except BaseException:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def _read_vault_file(path: Path) -> VaultFile:
    """Read and schema-validate a vault file from disk."""
    resolved = path.expanduser()
    if not resolved.exists():
        raise VaultNotFoundError(f"Vault file not found at {resolved}")
    if resolved.is_dir():
        raise VaultCorruptedError(f"Vault path points to a directory, not a file: {resolved}")

    try:
        raw_text = resolved.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise VaultCorruptedError(f"Unable to read vault file {resolved}: {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise VaultCorruptedError(f"Vault file is not valid JSON: {exc}") from exc

    return VaultFile.from_dict(data)


def init_vault(
    path: Path,
    master_password: str,
    *,
    kdf_params: KdfParams | None = None,
    overwrite: bool = False,
) -> VaultSession:
    """Initialize a brand-new AES-256-GCM encrypted vault on disk."""
    resolved = path.expanduser()
    if resolved.exists() and not overwrite:
        raise VaultAlreadyExistsError(f"Vault already exists at {resolved}")

    params = kdf_params or KdfParams()
    salt = generate_salt(params.salt_length)
    key = derive_key(master_password, salt, params)
    verifier = create_verifier(key, VAULT_FORMAT_VERSION)
    now = utc_now_iso()

    header = VaultHeader(
        version=VAULT_FORMAT_VERSION,
        cipher=DEFAULT_CIPHER_NAME,
        kdf=DEFAULT_KDF_NAME,
        kdf_params=params,
        salt_b64=b64_encode(salt),
        verifier=verifier,
        created_at=now,
        updated_at=now,
    )
    vault_file = VaultFile(header=header, entries={})
    _write_vault_atomic(resolved, vault_file)
    return VaultSession(vault_path=resolved, key=key, vault_file=vault_file)


def unlock_vault(path: Path, master_password: str) -> VaultSession:
    """Load a vault file, derive the key via Scrypt, and verify the canary blob."""
    resolved = path.expanduser()
    vault_file = _read_vault_file(resolved)
    header = vault_file.header
    salt = b64_decode(header.salt_b64, field_name="header.salt_b64")
    if len(salt) != header.kdf_params.salt_length:
        raise VaultCorruptedError("Header salt length does not match KDF parameters.")

    key = derive_key(master_password, salt, header.kdf_params)
    verify_verifier(key, header.verifier, header.version)
    return VaultSession(vault_path=resolved, key=key, vault_file=vault_file)


def get_vault_info(path: Path) -> VaultInfo:
    """Inspect non-sensitive vault header metadata without decrypting entries."""
    resolved = path.expanduser()
    vault_file = _read_vault_file(resolved)
    header = vault_file.header
    return VaultInfo(
        vault_path=str(resolved),
        version=header.version,
        cipher=header.cipher,
        kdf=header.kdf,
        kdf_params=header.kdf_params,
        entry_count=len(vault_file.entries),
        created_at=header.created_at,
        updated_at=header.updated_at,
    )


def _touch_header_timestamp(vault_file: VaultFile) -> None:
    header = vault_file.header
    vault_file.header = VaultHeader(
        version=header.version,
        cipher=header.cipher,
        kdf=header.kdf,
        kdf_params=header.kdf_params,
        salt_b64=header.salt_b64,
        verifier=header.verifier,
        created_at=header.created_at,
        updated_at=utc_now_iso(),
    )


def _decrypt_all_entries(session: VaultSession) -> list[VaultEntry]:
    version = session.vault_file.header.version
    return [
        decrypt_entry(session.key, record, version)
        for record in session.vault_file.entries.values()
    ]


def _resolve_entry(session: VaultSession, id_or_title: str) -> VaultEntry:
    query = id_or_title.strip()
    if not query:
        raise ValidationError("Entry ID or title must not be empty.")

    version = session.vault_file.header.version
    # 1. Exact ID match
    if query in session.vault_file.entries:
        return decrypt_entry(session.key, session.vault_file.entries[query], version)

    # 2. Unique ID prefix match (>= 4 characters)
    if len(query) >= 4:
        prefix_ids = [eid for eid in session.vault_file.entries if eid.startswith(query)]
        if len(prefix_ids) == 1:
            return decrypt_entry(session.key, session.vault_file.entries[prefix_ids[0]], version)
        if len(prefix_ids) > 1:
            raise ValidationError(
                f"Ambiguous entry ID prefix {query!r}; matches {len(prefix_ids)} entries."
            )

    # 3. Exact title match, then case-insensitive title match
    entries = _decrypt_all_entries(session)
    for entry in entries:
        if entry.title == query:
            return entry

    lowered = query.lower()
    ci_matches = [entry for entry in entries if entry.title.lower() == lowered]
    if len(ci_matches) == 1:
        return ci_matches[0]
    if len(ci_matches) > 1:
        raise ValidationError(
            f"Multiple entries match title {query!r}; specify the entry ID instead."
        )

    raise EntryNotFoundError(f"No entry found matching {id_or_title!r}.")


def add_entry(
    session: VaultSession,
    *,
    title: str,
    entry_type: EntryType = "credential",
    username: str = "",
    secret: str = "",
    url: str = "",
    tags: list[str] | None = None,
    notes: str = "",
    entry_id: str | None = None,
) -> VaultEntry:
    """Encrypt and store a new entry in the vault."""
    clean_title = title.strip()
    if not clean_title:
        raise ValidationError("Entry title must not be empty.")

    existing = _decrypt_all_entries(session)
    if any(item.title.lower() == clean_title.lower() for item in existing):
        raise DuplicateEntryError(f"An entry titled {clean_title!r} already exists.")

    now = utc_now_iso()
    entry_kwargs = {
        "title": clean_title,
        "entry_type": entry_type,
        "username": username,
        "secret": secret,
        "url": url,
        "tags": normalize_tags(tags),
        "notes": notes,
        "created_at": now,
        "updated_at": now,
    }
    if entry_id is not None:
        if entry_id in session.vault_file.entries:
            raise DuplicateEntryError(f"An entry with ID {entry_id!r} already exists.")
        entry_kwargs["id"] = entry_id

    entry = VaultEntry(**entry_kwargs)
    record = encrypt_entry(session.key, entry, session.vault_file.header.version)
    session.vault_file.entries[entry.id] = record
    _touch_header_timestamp(session.vault_file)
    _write_vault_atomic(session.vault_path, session.vault_file)
    return entry


def get_entry(session: VaultSession, id_or_title: str) -> VaultEntry:
    """Retrieve and decrypt a single entry by ID, unique ID prefix, or title."""
    return _resolve_entry(session, id_or_title)


def list_entries(
    session: VaultSession,
    *,
    tag: str | None = None,
    entry_type: EntryType | None = None,
) -> list[VaultEntry]:
    """List decrypted entries, optionally filtered by tag and/or entry type."""
    entries = _decrypt_all_entries(session)
    if tag is not None:
        target_tag = tag.strip().lower()
        entries = [entry for entry in entries if target_tag in entry.tags]
    if entry_type is not None:
        entries = [entry for entry in entries if entry.entry_type == entry_type]
    return sorted(entries, key=lambda item: item.title.lower())


def update_entry(
    session: VaultSession,
    id_or_title: str,
    *,
    title: str | None = None,
    entry_type: EntryType | None = None,
    username: str | None = None,
    secret: str | None = None,
    url: str | None = None,
    tags: list[str] | None = None,
    notes: str | None = None,
) -> VaultEntry:
    """Update one or more fields of an existing entry and re-encrypt with a fresh nonce."""
    current = _resolve_entry(session, id_or_title)

    new_title = current.title if title is None else title.strip()
    if not new_title:
        raise ValidationError("Entry title must not be empty.")

    if new_title.lower() != current.title.lower():
        existing = _decrypt_all_entries(session)
        if any(
            item.id != current.id and item.title.lower() == new_title.lower() for item in existing
        ):
            raise DuplicateEntryError(f"Another entry titled {new_title!r} already exists.")

    updated = VaultEntry(
        id=current.id,
        title=new_title,
        entry_type=current.entry_type if entry_type is None else entry_type,
        username=current.username if username is None else username,
        secret=current.secret if secret is None else secret,
        url=current.url if url is None else url,
        tags=current.tags if tags is None else normalize_tags(tags),
        notes=current.notes if notes is None else notes,
        created_at=current.created_at,
        updated_at=utc_now_iso(),
    )

    record = encrypt_entry(session.key, updated, session.vault_file.header.version)
    session.vault_file.entries[updated.id] = record
    _touch_header_timestamp(session.vault_file)
    _write_vault_atomic(session.vault_path, session.vault_file)
    return updated


def delete_entry(session: VaultSession, id_or_title: str) -> VaultEntry:
    """Delete an entry from the vault and persist atomically."""
    target = _resolve_entry(session, id_or_title)
    del session.vault_file.entries[target.id]
    _touch_header_timestamp(session.vault_file)
    _write_vault_atomic(session.vault_path, session.vault_file)
    return target


def search_entries(session: VaultSession, query: str) -> list[VaultEntry]:
    """Perform an in-memory decrypted case-insensitive search across entry metadata & notes."""
    needle = query.strip().lower()
    if not needle:
        raise ValidationError("Search query must not be empty.")

    matches: list[VaultEntry] = []
    for entry in _decrypt_all_entries(session):
        haystack = " ".join(
            [
                entry.title,
                entry.username,
                entry.url,
                entry.notes,
                " ".join(entry.tags),
            ]
        ).lower()
        if needle in haystack:
            matches.append(entry)

    return sorted(matches, key=lambda item: item.title.lower())


def _build_rekeyed_vault_file(
    session: VaultSession,
    new_master_password: str,
    *,
    new_kdf_params: KdfParams | None = None,
) -> tuple[bytes, VaultFile]:
    """Decrypt all entries and re-encrypt them under a new key, fresh salt, and fresh nonces."""
    old_header = session.vault_file.header
    params = new_kdf_params or old_header.kdf_params
    entries = _decrypt_all_entries(session)

    new_salt = generate_salt(params.salt_length)
    new_key = derive_key(new_master_password, new_salt, params)
    new_verifier = create_verifier(new_key, old_header.version)
    now = utc_now_iso()

    new_header = VaultHeader(
        version=old_header.version,
        cipher=old_header.cipher,
        kdf=old_header.kdf,
        kdf_params=params,
        salt_b64=b64_encode(new_salt),
        verifier=new_verifier,
        created_at=old_header.created_at,
        updated_at=now,
    )
    new_records = {entry.id: encrypt_entry(new_key, entry, old_header.version) for entry in entries}
    return new_key, VaultFile(header=new_header, entries=new_records)


def rekey_vault(
    session: VaultSession,
    new_master_password: str,
    *,
    new_kdf_params: KdfParams | None = None,
) -> VaultSession:
    """Rotate salt and re-encrypt every entry under a new master password atomically."""
    new_key, new_vault_file = _build_rekeyed_vault_file(
        session,
        new_master_password,
        new_kdf_params=new_kdf_params,
    )
    _write_vault_atomic(session.vault_path, new_vault_file)
    session.key = new_key
    session.vault_file = new_vault_file
    return session


def export_encrypted_backup(
    session: VaultSession,
    backup_path: Path,
    *,
    backup_password: str | None = None,
) -> Path:
    """Export an encrypted vault backup without writing plaintext secrets to disk.

    If `backup_password` is provided, the exported backup receives a fresh salt and
    re-encrypted entries under that backup password. Otherwise, an integrity-verified
    copy of the encrypted vault envelope is written atomically.
    """
    resolved_backup = backup_path.expanduser()
    entries = _decrypt_all_entries(session)
    if backup_password is not None:
        _, export_file = _build_rekeyed_vault_file(session, backup_password)
    else:
        version = session.vault_file.header.version
        # Re-encrypt into a clean copy so every entry is verified and gets fresh nonces.
        export_records = {entry.id: encrypt_entry(session.key, entry, version) for entry in entries}
        export_file = VaultFile(header=session.vault_file.header, entries=export_records)

    _write_vault_atomic(resolved_backup, export_file)
    return resolved_backup


def import_encrypted_backup(
    backup_path: Path,
    target_vault_path: Path,
    master_password: str,
    *,
    overwrite: bool = False,
) -> VaultSession:
    """Verify and import an encrypted backup into `target_vault_path` atomically."""
    resolved_target = target_vault_path.expanduser()
    if resolved_target.exists() and not overwrite:
        raise VaultAlreadyExistsError(f"Target vault already exists at {resolved_target}")

    session = unlock_vault(backup_path, master_password)
    # Decrypt all entries to verify full AEAD integrity across every record before importing.
    _decrypt_all_entries(session)

    _write_vault_atomic(resolved_target, session.vault_file)
    session.vault_path = resolved_target
    return session
