# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-06

### Added
- Scrypt key derivation (`N=2^15, r=8, p=1`) with 16-byte OS CSPRNG salts and configurable `KdfParams`.
- Per-entry AES-256-GCM authenticated encryption with fresh 96-bit nonces and canonical `(vault_version, entry_id)` AAD anti-swap binding.
- Encrypted canary header verifier with constant-time comparison (`hmac.compare_digest`).
- Atomic vault persistence (`tempfile.mkstemp` + `os.fsync` + `os.replace` + `0o600` permissions).
- Full vault service operations: `init_vault`, `unlock_vault`, `add_entry`, `get_entry`, `list_entries`, `update_entry`, `delete_entry`, `search_entries`, `rekey_vault`, `export_encrypted_backup`, `import_encrypted_backup`, and `get_vault_info`.
- CSPRNG password and passphrase generator (`services/pwgen.py`) using `secrets.choice`.
- Typer + Rich CLI (`vault`) with `init`, `add`, `get`, `list`, `search`, `update`, `delete`, `rekey`, `backup-export`, `backup-import`, `gen-password`, and `info`.
- Comprehensive test suite (`test_crypto.py`, `test_vault.py`, `test_cli.py`), `CRYPTO_DESIGN.md`, `Dockerfile`, and GitHub Actions CI.
