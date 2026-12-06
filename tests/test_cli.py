"""End-to-end CLI tests using Typer's CliRunner."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from aes_vault.cli import app

runner = CliRunner()


def test_cli_help_and_version() -> None:
    help_res = runner.invoke(app, ["--help"])
    assert help_res.exit_code == 0
    assert "Encrypted local password & secret vault" in help_res.stdout

    ver_res = runner.invoke(app, ["--version"])
    assert ver_res.exit_code == 0
    assert "aes-vault-cli 0.1.0" in ver_res.stdout


def test_cli_gen_password_and_passphrase() -> None:
    pw_res = runner.invoke(app, ["gen-password", "--length", "24", "--no-symbols"])
    assert pw_res.exit_code == 0
    generated = pw_res.stdout.strip()
    assert len(generated) == 24

    phrase_res = runner.invoke(app, ["gen-password", "--passphrase", "--words", "4"])
    assert phrase_res.exit_code == 0
    assert len(phrase_res.stdout.strip().split("-")) == 4


def test_cli_full_vault_workflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault_file = tmp_path / "cli-vault.enc"
    monkeypatch.delenv("AES_VAULT_MASTER_PASSWORD", raising=False)
    monkeypatch.setenv("TEST_VAULT_PW", "cli-master-secret")
    monkeypatch.setenv("TEST_NEW_PW", "cli-rotated-secret")

    # 1. Init vault via --password-env
    res = runner.invoke(
        app,
        ["init", "--vault", str(vault_file), "--password-env", "TEST_VAULT_PW"],
    )
    assert res.exit_code == 0, res.output
    assert vault_file.exists()

    # 2. Add credential and note
    res = runner.invoke(
        app,
        [
            "add",
            "--vault",
            str(vault_file),
            "--password-env",
            "TEST_VAULT_PW",
            "--title",
            "GitLab",
            "--username",
            "ruzen05",
            "--secret",
            "glpat-super-secret",
            "--url",
            "https://gitlab.com",
            "--tag",
            "dev",
            "--tag",
            "git",
            "--notes",
            "Main repo token",
        ],
    )
    assert res.exit_code == 0, res.output

    res = runner.invoke(
        app,
        [
            "add",
            "--vault",
            str(vault_file),
            "--password-env",
            "TEST_VAULT_PW",
            "--title",
            "Backup Seed",
            "--type",
            "note",
            "--generate",
            "--tag",
            "recovery",
        ],
    )
    assert res.exit_code == 0, res.output

    # 3. Info shows crypto params and count, never secrets
    res = runner.invoke(app, ["info", "--vault", str(vault_file)])
    assert res.exit_code == 0, res.output
    assert "AES-256-GCM" in res.stdout
    assert "scrypt" in res.stdout
    assert "2" in res.stdout
    assert "glpat-super-secret" not in res.stdout

    # 4. List & search never reveal secrets
    res = runner.invoke(
        app,
        ["list", "--vault", str(vault_file), "--password-env", "TEST_VAULT_PW", "--tag", "dev"],
    )
    assert res.exit_code == 0, res.output
    assert "GitLab" in res.stdout
    assert "Backup Seed" not in res.stdout
    assert "glpat-super-secret" not in res.stdout

    res = runner.invoke(
        app,
        ["search", "repo", "--vault", str(vault_file), "--password-env", "TEST_VAULT_PW"],
    )
    assert res.exit_code == 0, res.output
    assert "GitLab" in res.stdout

    # 5. Get masks secret by default, reveals only with --reveal
    res = runner.invoke(
        app,
        ["get", "GitLab", "--vault", str(vault_file), "--password-env", "TEST_VAULT_PW"],
    )
    assert res.exit_code == 0, res.output
    assert "glpat-super-secret" not in res.stdout
    assert "••••••••••••" in res.stdout

    res = runner.invoke(
        app,
        [
            "get",
            "GitLab",
            "--reveal",
            "--vault",
            str(vault_file),
            "--password-env",
            "TEST_VAULT_PW",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "glpat-super-secret" in res.stdout

    # 6. Update entry
    res = runner.invoke(
        app,
        [
            "update",
            "GitLab",
            "--vault",
            str(vault_file),
            "--password-env",
            "TEST_VAULT_PW",
            "--secret",
            "glpat-updated-secret",
        ],
    )
    assert res.exit_code == 0, res.output

    # 7. Rekey vault
    res = runner.invoke(
        app,
        [
            "rekey",
            "--vault",
            str(vault_file),
            "--password-env",
            "TEST_VAULT_PW",
            "--new-password-env",
            "TEST_NEW_PW",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "Vault rekeyed successfully" in res.stdout

    # Old password now fails
    bad_res = runner.invoke(
        app,
        ["list", "--vault", str(vault_file), "--password-env", "TEST_VAULT_PW"],
    )
    assert bad_res.exit_code == 1

    # New password succeeds and reveals updated secret
    res = runner.invoke(
        app,
        [
            "get",
            "GitLab",
            "--reveal",
            "--vault",
            str(vault_file),
            "--password-env",
            "TEST_NEW_PW",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "glpat-updated-secret" in res.stdout

    # 8. Export & import encrypted backup
    backup_file = tmp_path / "cli-backup.enc"
    restored_file = tmp_path / "cli-restored.enc"
    res = runner.invoke(
        app,
        [
            "backup-export",
            str(backup_file),
            "--vault",
            str(vault_file),
            "--password-env",
            "TEST_NEW_PW",
        ],
    )
    assert res.exit_code == 0, res.output
    assert backup_file.exists()

    res = runner.invoke(
        app,
        [
            "backup-import",
            str(backup_file),
            "--vault",
            str(restored_file),
            "--password-env",
            "TEST_NEW_PW",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "Imported 2 verified entry/entries" in res.stdout

    # 9. Delete entry with --yes
    res = runner.invoke(
        app,
        [
            "delete",
            "Backup Seed",
            "--yes",
            "--vault",
            str(vault_file),
            "--password-env",
            "TEST_NEW_PW",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "Deleted" in res.stdout


def test_cli_interactive_hidden_prompt_and_missing_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault_file = tmp_path / "prompt.enc"
    monkeypatch.delenv("AES_VAULT_MASTER_PASSWORD", raising=False)

    # Init via interactive hidden confirmation prompt
    res = runner.invoke(
        app,
        ["init", "--vault", str(vault_file)],
        input="prompt-secret\nprompt-secret\n",
    )
    assert res.exit_code == 0, res.output

    # Missing env var fails cleanly
    missing_res = runner.invoke(
        app,
        ["list", "--vault", str(vault_file), "--password-env", "DOES_NOT_EXIST"],
    )
    assert missing_res.exit_code == 1
