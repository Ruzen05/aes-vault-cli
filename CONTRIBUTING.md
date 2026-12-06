# Contributing to aes-vault-cli

Thank you for your interest in contributing to `aes-vault-cli`!

## Local Development Setup

```bash
git clone https://github.com/Ruzen05/aes-vault-cli.git
cd aes-vault-cli
uv sync --python 3.12
```

## Code Quality Checks

Before opening a pull request, verify formatting, linting, and all tests pass:

```bash
uv run ruff format .
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```

## Security & Cryptography Guidelines

- **Never roll custom cryptographic primitives.** Use audited primitives from `cryptography.hazmat`.
- **Never log or print master keys or plaintext secrets** outside explicit `--reveal` flows.
- **Maintain AAD binding and unique 96-bit nonces** on every AEAD encryption path.
- **Security disclosures:** Please report suspected vulnerabilities privately rather than opening a public issue with exploit details.
