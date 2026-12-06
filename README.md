# aes-vault-cli

[![CI](https://github.com/Ruzen05/aes-vault-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/Ruzen05/aes-vault-cli/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![Cryptography](https://img.shields.io/badge/crypto-Scrypt%20%2B%20AES--256--GCM-orange.svg)](docs/CRYPTO_DESIGN.md)

An educational, production-grade encrypted local password & secret vault CLI powered by **Scrypt** memory-hard key derivation and **AES-256-GCM** authenticated encryption with **Associated Authenticated Data (AAD)**.

---

## Architecture & Cryptographic Pipeline

```mermaid
flowchart LR
    MP["Master Password\n(hidden prompt / env)"] --> KDF["Scrypt KDF\nN=2^15, r=8, p=1\n+ 128-bit random salt"]
    KDF --> KEY["256-bit Master Key\n(in-memory only)"]
    KEY --> VER["Header Canary Verifier\nAES-256-GCM + AAD(v)"]
    KEY --> AEAD["Per-Entry AES-256-GCM\n96-bit fresh nonce\n+ AAD(vault_version, entry_id)"]
    VER --> ATOMIC["Atomic Vault Writer\nmkstemp -> fsync -> chmod 0600 -> os.replace"]
    AEAD --> ATOMIC
    ATOMIC --> DISK[("vault.enc\nZero plaintext at rest")]
```

---

## Cryptography Fundamentals (Why This Design?)

`aes-vault-cli` is intentionally built to demonstrate real-world applied cryptography without hand-rolled primitives:

1. **Memory-Hard Key Derivation (`Scrypt`)**
   - Passwords have far lower entropy than 256-bit symmetric keys.
   - Instead of raw hashes (`SHA-256`) that GPUs evaluate billions of times per second, `Scrypt` (`N=32768, r=8, p=1`) requires ~32 MiB of RAM per derivation attempt alongside a 16-byte `os.urandom(16)` salt.
2. **Authenticated Encryption (`AES-256-GCM`)**
   - Every entry is encrypted individually using `cryptography.hazmat.primitives.ciphers.aead.AESGCM` with a fresh 96-bit `os.urandom(12)` nonce.
   - GCM produces a 128-bit authentication tag (`InvalidTag` on even a 1-bit modification), providing **Confidentiality + Integrity + Authenticity**.
3. **Anti-Swap AAD Binding `(vault_version, entry_id)`**
   - Each entry's ciphertext is cryptographically bound to canonical Associated Authenticated Data containing the vault format version and the entry's UUID.
   - If an attacker swaps encrypted blobs between two entries inside `vault.enc`, decryption immediately fails authentication.
4. **Encrypted Canary Verifier & Zero Plaintext Metadata**
   - Titles, usernames, URLs, tags, notes, and secrets are all encrypted inside each entry payload.
   - Master password verification decrypts an encrypted canary blob in the vault header rather than storing a password hash.
5. **Atomic Persistence & Restrictive Permissions**
   - Updates write to a temporary file in the same directory, `fsync`, apply `0o600` permissions (on POSIX), and atomically swap via `os.replace`.

For a full security analysis and threat model, see [`docs/CRYPTO_DESIGN.md`](docs/CRYPTO_DESIGN.md).

---

## Installation

### Using `uv` (Recommended)

```bash
git clone https://github.com/Ruzen05/aes-vault-cli.git
cd aes-vault-cli
uv sync
uv run vault --help
```

### Using `pip`

```bash
pip install -e .
vault --help
```

---

## CLI Reference

You can also run via `python -m aes_vault ...`. All vault commands accept `--vault <path>` (or `AES_VAULT_PATH`) and `--password-env <VAR>` (or prompt securely with hidden input).

| Command | Description | Example |
| --- | --- | --- |
| `init` | Initialize a new encrypted vault | `vault init` |
| `add` | Add a credential or secure note | `vault add --title GitHub --username ruzen --tag dev` |
| `get` | View an entry (`--reveal` shows secret) | `vault get GitLab --reveal` |
| `list` | List entries (`--tag`, `--type` filters) | `vault list --tag prod` |
| `search` | In-memory decrypted search | `vault search aws` |
| `update` | Update fields and rotate entry nonce | `vault update GitLab --secret "new-token"` |
| `delete` | Delete an entry (`--yes` skips prompt) | `vault delete GitLab --yes` |
| `rekey` | Rotate salt & re-encrypt under new password | `vault rekey` |
| `backup-export` | Export integrity-verified encrypted backup | `vault backup-export ./vault-backup.enc` |
| `backup-import` | Verify & restore an encrypted backup | `vault backup-import ./vault-backup.enc` |
| `gen-password` | Generate CSPRNG password or passphrase | `vault gen-password --length 24` |
| `info` | Show cipher, KDF params, and entry count | `vault info` |

### Quickstart Example

```bash
# 1. Initialize a vault (prompts securely for master password)
vault init --vault ~/.aes-vault/vault.enc

# 2. Generate a strong password and store a credential
vault add --vault ~/.aes-vault/vault.enc \
  --title "GitHub PAT" \
  --username "Ruzen05" \
  --generate \
  --url "https://github.com" \
  --tag dev --tag tokens

# 3. Inspect cryptographic header (no password needed, zero secrets shown)
vault info --vault ~/.aes-vault/vault.enc

# 4. Retrieve entry (masked by default; pass --reveal to show secret)
vault get "GitHub PAT" --vault ~/.aes-vault/vault.enc
vault get "GitHub PAT" --reveal --vault ~/.aes-vault/vault.enc

# 5. Rotate master password & salt across all entries
vault rekey --vault ~/.aes-vault/vault.enc
```

---

## Docker

```bash
docker build -t aes-vault-cli .
docker run --rm -it -v "$HOME/.aes-vault:/home/vaultuser/.aes-vault" aes-vault-cli info
```

---

## Development & Testing

```bash
uv sync --python 3.12
uv run ruff format --check .
uv run ruff check .
uv run pytest -v
```

---

## License

MIT License — Copyright (c) 2026 Ruzen05. See [`LICENSE`](LICENSE).
