# Cryptographic Design & Threat Model

This document explains the cryptographic architecture of `aes-vault-cli`, the rationale behind each primitive, and the system's explicit threat model.

---

## 1. Key Derivation: Scrypt vs. Fast Hashes

Human-chosen master passwords have far less entropy than a uniformly random 256-bit key. If an attacker obtains `vault.enc`, they can perform an **offline brute-force / dictionary attack** limited only by how fast their hardware computes the Key Derivation Function (KDF).

* **Why NOT SHA-256 / SHA-512?** Unsalted or raw cryptographic hashes are designed to be fast. Modern GPUs evaluate billions of SHA-256 hashes per second.
* **Why Scrypt?** `Scrypt` (`cryptography.hazmat.primitives.kdf.scrypt.Scrypt`) is **memory-hard**. With default parameters (`N = 2^15 = 32768`, `r = 8`, `p = 1`), each derivation requires:
  $$\text{Memory} \approx 128 \cdot N \cdot r \cdot p = 128 \times 32768 \times 8 \times 1 = 32\text{ MiB}$$
  Memory bandwidth and SRAM limits severely constrain massively parallel GPU/ASIC cracking.
* **Per-Vault Random Salt:** Each vault generates a fresh 16-byte (`128-bit`) salt via `os.urandom(16)`, defeating precomputed rainbow tables and ensuring identical passwords in two vaults yield completely unrelated keys.

---

## 2. Authenticated Encryption (AEAD): AES-256-GCM

Unauthenticated encryption modes (such as AES-CBC without HMAC, or AES-CTR alone) only provide confidentiality—an attacker can flip ciphertext bits to cause predictable plaintext modifications (malleability) or padding oracle attacks.

`aes-vault-cli` uses **AES-256-GCM** (`AESGCM(key)`), an **AEAD** (Authenticated Encryption with Associated Data) construction:

1. **Confidentiality:** 256-bit AES in Counter (CTR) mode encrypts the JSON-encoded `VaultEntry` payload (`title`, `entry_type`, `username`, `secret`, `url`, `tags`, `notes`, timestamps).
2. **Integrity & Authenticity:** GHASH computes a 128-bit authentication tag over the AAD and ciphertext. Any modification to the nonce, ciphertext, tag, or AAD causes `decrypt()` to raise `InvalidTag` before returning any plaintext.

---

## 3. Nonce Uniqueness

AES-GCM is **catastrophically sensitive to `(key, nonce)` reuse**: encrypting two different messages under the same `(key, nonce)` leaks the XOR of the plaintexts and enables GHASH authentication key recovery.

* Every encryption call (`create_verifier`, `encrypt_entry`, `update_entry`, `rekey_vault`) generates a fresh **96-bit (12-byte)** random nonce via `os.urandom(12)`.
* With 96-bit random nonces, the birthday-bound collision probability reaches $2^{-32}$ only after $2^{32} \approx 4.29 \times 10^9$ encryptions under a single key.
* Performing `rekey_vault` rotates the salt and derives an entirely new 256-bit key, resetting the nonce counter space.

---

## 4. AAD Anti-Swap Protection

Each encrypted entry record binds canonical **Associated Authenticated Data (AAD)**:

```json
{"id":"<entry_id>","scope":"entry","v":1}
```

### What attack does this prevent?

Suppose `vault.enc` contains two encrypted entries:
- `entry_A`: `id = "1111..."`, low-privilege service password
- `entry_B`: `id = "2222..."`, production database root password

Even though both records are encrypted with the same vault key, an attacker who copies `entry_B`'s ciphertext+nonce into `entry_A`'s record (or downgrades an entry across format versions) **cannot** decrypt it under `entry_A`, because `entry_A`'s AAD (`"id":"1111..."`) does not match the AAD used to compute `entry_B`'s GCM tag. `AESGCM.decrypt()` immediately raises `InvalidTag` (surfaced as `VaultAuthError`).

As a defense-in-depth check, `decrypt_entry()` also asserts `decrypted_entry.id == record.id`.

---

## 5. Master Password Verification via Encrypted Canary

Rather than storing a password hash alongside the vault key (which could leak information about the password or separate authentication from decryption), the header stores an encrypted canary blob:

```python
VERIFIER_CANARY = b"aes-vault:master-key-verifier:v1"
```

1. On `init_vault`, the canary is encrypted with `AES-256-GCM` using `AAD = {"scope":"verifier","v":1}`.
2. On `unlock_vault`, the derived key attempts to decrypt the canary.
   - A wrong master password fails the GCM authentication tag check (`InvalidTag` → `VaultAuthError`).
   - Plaintext equality is checked via `hmac.compare_digest` as a secondary constant-time check.

---

## 6. Atomic File Persistence & Permissions

Corrupting `vault.enc` mid-write (power loss, Ctrl+C, disk full) could destroy all stored secrets. To prevent partial writes:

1. Serialized JSON is written to a temporary file (`tempfile.mkstemp`) in the **same directory** as the target vault (guaranteeing the temp file and target live on the same filesystem).
2. `flush()` and `os.fsync()` commit bytes to storage.
3. `os.chmod(..., 0o600)` restricts file permissions to owner read/write on POSIX systems.
4. `os.replace(tmp_path, vault_path)` atomically replaces the target file.

---

## 7. Threat Model

### In-Scope (Protected Against)
- **Offline disk theft / backup exposure:** Without the master password, `vault.enc` reveals only the format version, KDF parameters, salt, verifier ciphertext, entry UUIDs, and ciphertext lengths. Entry titles, usernames, URLs, tags, notes, and secrets are encrypted.
- **Ciphertext tampering / bit-flipping / truncation:** Detected via AES-256-GCM 128-bit authentication tags and strict JSON schema validation.
- **Cross-entry ciphertext swapping / version rollback:** Prevented by canonical `(vault_version, entry_id)` AAD binding.
- **Accidental secret leakage in UI/logs:** `VaultEntry.__repr__` and `VaultSession.__repr__` redact keys and secrets; `list`, `search`, `info`, and default `get` never display secrets unless `--reveal` is explicitly passed.

### Out-of-Scope (Limitations)
- **Compromised host OS / active keylogger / root memory scraper:** While the vault is unlocked in a running process, the derived 256-bit key and decrypted entries reside in Python memory (`bytes`/`str` objects are immutable and garbage-collected rather than guaranteed `mlock()`-zeroed by the CPython runtime).
- **Weak user-chosen master passwords:** Scrypt raises the cost per guess, but a short dictionary password (e.g., `"password123"`) remains vulnerable to targeted guessing. Users should choose high-entropy passphrases.
- **Side-channel attacks on shared multi-tenant hardware:** Cache-timing attacks on the same physical CPU core are outside the threat model of a local CLI tool.
