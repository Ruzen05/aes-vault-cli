"""Typer + Rich command-line interface for aes-vault-cli."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from dotenv import load_dotenv
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from aes_vault import __version__
from aes_vault.config import DEFAULT_PASSWORD_ENV_VAR, default_vault_path
from aes_vault.exceptions import VaultError
from aes_vault.models import EntryType, VaultEntry
from aes_vault.services.pwgen import generate_passphrase, generate_password
from aes_vault.services.vault import (
    VaultSession,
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

load_dotenv()

app = typer.Typer(
    name="vault",
    help="Encrypted local password & secret vault powered by Scrypt and AES-256-GCM.",
    no_args_is_help=True,
    rich_markup_mode="rich",
)

console = Console()
err_console = Console(stderr=True)


@dataclass(slots=True)
class CliContext:
    """Shared CLI options propagated from the root callback."""

    vault: Path | None = None
    password_env: str | None = None


VaultOption = Annotated[
    Path | None,
    typer.Option(
        "--vault",
        "-V",
        help="Path to the encrypted vault file (defaults to ~/.aes-vault/vault.enc).",
    ),
]

PasswordEnvOption = Annotated[
    str | None,
    typer.Option(
        "--password-env",
        help="Environment variable containing the master password (avoids interactive prompt).",
    ),
]


def _fail(message: str) -> NoReturn:
    err_console.print(Panel(message, title="Vault Error", border_style="red"))
    raise typer.Exit(code=1)


def _resolve_vault_path(ctx: typer.Context, vault_opt: Path | None) -> Path:
    if vault_opt is not None:
        return vault_opt.expanduser()
    obj = ctx.obj if isinstance(ctx.obj, CliContext) else None
    if obj and obj.vault is not None:
        return obj.vault.expanduser()
    return default_vault_path()


def _resolve_password(
    ctx: typer.Context,
    password_env: str | None,
    *,
    prompt_text: str = "Master password",
    confirm: bool = False,
) -> str:
    obj = ctx.obj if isinstance(ctx.obj, CliContext) else None
    env_name = password_env or (obj.password_env if obj else None)

    if env_name:
        value = os.environ.get(env_name)
        if not value:
            _fail(f"Environment variable {env_name!r} is unset or empty.")
        return value

    default_env_val = os.environ.get(DEFAULT_PASSWORD_ENV_VAR)
    if default_env_val:
        return default_env_val

    password: str = typer.prompt(
        prompt_text,
        hide_input=True,
        confirmation_prompt=confirm,
    )
    if not password:
        _fail("Master password must not be empty.")
    return password


def _open_session(
    ctx: typer.Context, vault_opt: Path | None, password_env: str | None
) -> VaultSession:
    vault_path = _resolve_vault_path(ctx, vault_opt)
    password = _resolve_password(ctx, password_env)
    try:
        return unlock_vault(vault_path, password)
    except VaultError as exc:
        _fail(str(exc))


def _render_entries_table(entries: list[VaultEntry], *, title: str = "Vault Entries") -> None:
    if not entries:
        console.print("[dim]No matching entries found.[/dim]")
        return

    table = Table(title=title, box=box.ROUNDED, show_lines=False)
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Title", style="bold white")
    table.add_column("Type", style="magenta", no_wrap=True)
    table.add_column("Username", style="green")
    table.add_column("Tags", style="yellow")
    table.add_column("Updated", style="dim", no_wrap=True)

    for entry in entries:
        short_id = entry.id[:8]
        tags_str = ", ".join(entry.tags) if entry.tags else "-"
        updated_short = entry.updated_at[:19].replace("T", " ")
        table.add_row(
            short_id,
            entry.title,
            entry.entry_type,
            entry.username or "-",
            tags_str,
            updated_short,
        )

    console.print(table)


def _render_entry_detail(entry: VaultEntry, *, reveal: bool) -> None:
    secret_display = entry.secret if reveal else ("••••••••••••" if entry.secret else "<empty>")
    lines = [
        f"[bold cyan]ID:[/bold cyan]         {entry.id}",
        f"[bold cyan]Title:[/bold cyan]      {entry.title}",
        f"[bold cyan]Type:[/bold cyan]       {entry.entry_type}",
        f"[bold cyan]Username:[/bold cyan]   {entry.username or '-'}",
        f"[bold cyan]Secret:[/bold cyan]     {secret_display}",
        f"[bold cyan]URL:[/bold cyan]        {entry.url or '-'}",
        f"[bold cyan]Tags:[/bold cyan]       {', '.join(entry.tags) if entry.tags else '-'}",
        f"[bold cyan]Notes:[/bold cyan]      {entry.notes or '-'}",
        f"[bold cyan]Created:[/bold cyan]    {entry.created_at}",
        f"[bold cyan]Updated:[/bold cyan]    {entry.updated_at}",
    ]
    border = "yellow" if reveal else "green"
    console.print(Panel("\n".join(lines), title=entry.title, border_style=border))


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"aes-vault-cli {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    vault: VaultOption = None,
    password_env: PasswordEnvOption = None,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-v",
            callback=_version_callback,
            is_eager=True,
            help="Show the aes-vault-cli version and exit.",
        ),
    ] = False,
) -> None:
    """Manage an AES-256-GCM encrypted local secret vault."""
    _ = version
    ctx.obj = CliContext(vault=vault, password_env=password_env)


@app.command("init")
def cmd_init(
    ctx: typer.Context,
    vault: VaultOption = None,
    password_env: PasswordEnvOption = None,
    force: Annotated[
        bool,
        typer.Option("--force", "-f", help="Overwrite an existing vault file if present."),
    ] = False,
) -> None:
    """Initialize a new AES-256-GCM encrypted vault."""
    vault_path = _resolve_vault_path(ctx, vault)
    password = _resolve_password(
        ctx,
        password_env,
        prompt_text="New master password",
        confirm=True,
    )
    try:
        session = init_vault(vault_path, password, overwrite=force)
    except VaultError as exc:
        _fail(str(exc))
    finally:
        password = ""

    params = session.vault_file.header.kdf_params
    session.lock()
    console.print(
        Panel(
            f"[green]Initialized encrypted vault[/green] at [bold]{vault_path}[/bold]\n"
            f"Cipher: AES-256-GCM | KDF: Scrypt (N={params.n}, r={params.r}, p={params.p})",
            title="Vault Ready",
            border_style="green",
        )
    )


@app.command("add")
def cmd_add(
    ctx: typer.Context,
    title: Annotated[str, typer.Option("--title", "-t", help="Unique title for the entry.")],
    entry_type: Annotated[
        str,
        typer.Option("--type", help="Entry type: 'credential' or 'note'."),
    ] = "credential",
    username: Annotated[str, typer.Option("--username", "-u", help="Username or login.")] = "",
    secret: Annotated[
        str | None,
        typer.Option("--secret", "-s", help="Secret value (omit to prompt securely)."),
    ] = None,
    generate: Annotated[
        bool,
        typer.Option("--generate", "-g", help="Auto-generate a strong secret password."),
    ] = False,
    url: Annotated[str, typer.Option("--url", help="Associated URL or service endpoint.")] = "",
    tag: Annotated[
        list[str] | None,
        typer.Option("--tag", help="Tag to attach (repeatable)."),
    ] = None,
    notes: Annotated[str, typer.Option("--notes", "-n", help="Additional notes.")] = "",
    vault: VaultOption = None,
    password_env: PasswordEnvOption = None,
) -> None:
    """Encrypt and store a new credential or secure note."""
    if entry_type not in ("credential", "note"):
        _fail("Invalid --type: must be 'credential' or 'note'.")
    typed_entry_type: EntryType = entry_type  # type: ignore[assignment]

    session = _open_session(ctx, vault, password_env)
    try:
        resolved_secret = secret
        if generate:
            resolved_secret = generate_password()
        elif resolved_secret is None and typed_entry_type == "credential":
            resolved_secret = typer.prompt("Entry secret", hide_input=True, default="")

        entry = add_entry(
            session,
            title=title,
            entry_type=typed_entry_type,
            username=username,
            secret=resolved_secret or "",
            url=url,
            tags=tag,
            notes=notes,
        )
    except VaultError as exc:
        _fail(str(exc))
    finally:
        session.lock()

    console.print(
        f"[green]Added[/green] {entry.entry_type} [bold]{entry.title}[/bold] "
        f"(id: [cyan]{entry.id}[/cyan])"
    )


@app.command("get")
def cmd_get(
    ctx: typer.Context,
    id_or_title: Annotated[str, typer.Argument(help="Entry ID, ID prefix, or title.")],
    reveal: Annotated[
        bool,
        typer.Option("--reveal", "-r", help="Display the decrypted secret in plaintext."),
    ] = False,
    vault: VaultOption = None,
    password_env: PasswordEnvOption = None,
) -> None:
    """Retrieve an entry by ID or title (secret masked unless --reveal is passed)."""
    session = _open_session(ctx, vault, password_env)
    try:
        entry = get_entry(session, id_or_title)
    except VaultError as exc:
        _fail(str(exc))
    finally:
        session.lock()

    _render_entry_detail(entry, reveal=reveal)


@app.command("list")
def cmd_list(
    ctx: typer.Context,
    tag: Annotated[str | None, typer.Option("--tag", help="Filter entries by tag.")] = None,
    entry_type: Annotated[
        str | None,
        typer.Option("--type", help="Filter by entry type ('credential' or 'note')."),
    ] = None,
    vault: VaultOption = None,
    password_env: PasswordEnvOption = None,
) -> None:
    """List vault entries without revealing secrets."""
    typed_filter: EntryType | None = None
    if entry_type is not None:
        if entry_type not in ("credential", "note"):
            _fail("Invalid --type: must be 'credential' or 'note'.")
        typed_filter = entry_type  # type: ignore[assignment]

    session = _open_session(ctx, vault, password_env)
    try:
        entries = list_entries(session, tag=tag, entry_type=typed_filter)
    except VaultError as exc:
        _fail(str(exc))
    finally:
        session.lock()

    _render_entries_table(entries)


@app.command("search")
def cmd_search(
    ctx: typer.Context,
    query: Annotated[str, typer.Argument(help="Case-insensitive search query.")],
    vault: VaultOption = None,
    password_env: PasswordEnvOption = None,
) -> None:
    """Search decrypted entries across titles, usernames, URLs, tags, and notes."""
    session = _open_session(ctx, vault, password_env)
    try:
        matches = search_entries(session, query)
    except VaultError as exc:
        _fail(str(exc))
    finally:
        session.lock()

    _render_entries_table(matches, title=f"Search Results for '{query}'")


@app.command("update")
def cmd_update(
    ctx: typer.Context,
    id_or_title: Annotated[str, typer.Argument(help="Entry ID, ID prefix, or title.")],
    title: Annotated[str | None, typer.Option("--title", "-t", help="New entry title.")] = None,
    username: Annotated[str | None, typer.Option("--username", "-u", help="New username.")] = None,
    secret: Annotated[str | None, typer.Option("--secret", "-s", help="New secret value.")] = None,
    prompt_secret: Annotated[
        bool,
        typer.Option("--prompt-secret", help="Prompt interactively for a new secret."),
    ] = False,
    url: Annotated[str | None, typer.Option("--url", help="New URL.")] = None,
    tag: Annotated[
        list[str] | None,
        typer.Option("--tag", help="Replace tags (repeatable)."),
    ] = None,
    notes: Annotated[str | None, typer.Option("--notes", "-n", help="New notes.")] = None,
    vault: VaultOption = None,
    password_env: PasswordEnvOption = None,
) -> None:
    """Update fields of an existing vault entry and re-encrypt with a fresh nonce."""
    session = _open_session(ctx, vault, password_env)
    try:
        new_secret = secret
        if prompt_secret:
            new_secret = typer.prompt("New entry secret", hide_input=True)
        entry = update_entry(
            session,
            id_or_title,
            title=title,
            username=username,
            secret=new_secret,
            url=url,
            tags=tag,
            notes=notes,
        )
    except VaultError as exc:
        _fail(str(exc))
    finally:
        session.lock()

    console.print(
        f"[green]Updated[/green] [bold]{entry.title}[/bold] (id: [cyan]{entry.id}[/cyan])"
    )


@app.command("delete")
def cmd_delete(
    ctx: typer.Context,
    id_or_title: Annotated[str, typer.Argument(help="Entry ID, ID prefix, or title.")],
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Skip confirmation prompt."),
    ] = False,
    vault: VaultOption = None,
    password_env: PasswordEnvOption = None,
) -> None:
    """Delete an entry from the vault."""
    session = _open_session(ctx, vault, password_env)
    try:
        entry = get_entry(session, id_or_title)
        if not yes:
            confirmed = typer.confirm(f"Delete entry '{entry.title}' ({entry.id})?")
            if not confirmed:
                console.print("[yellow]Deletion cancelled.[/yellow]")
                return
        deleted = delete_entry(session, entry.id)
    except VaultError as exc:
        _fail(str(exc))
    finally:
        session.lock()

    console.print(
        f"[green]Deleted[/green] [bold]{deleted.title}[/bold] (id: [cyan]{deleted.id}[/cyan])"
    )


@app.command("rekey")
def cmd_rekey(
    ctx: typer.Context,
    new_password_env: Annotated[
        str | None,
        typer.Option(
            "--new-password-env",
            help="Environment variable containing the new master password.",
        ),
    ] = None,
    vault: VaultOption = None,
    password_env: PasswordEnvOption = None,
) -> None:
    """Rotate the vault salt and re-encrypt all entries under a new master password."""
    session = _open_session(ctx, vault, password_env)
    try:
        if new_password_env:
            new_password = os.environ.get(new_password_env)
            if not new_password:
                _fail(f"Environment variable {new_password_env!r} is unset or empty.")
        else:
            new_password = typer.prompt(
                "New master password",
                hide_input=True,
                confirmation_prompt=True,
            )
        if not new_password:
            _fail("New master password must not be empty.")

        rekey_vault(session, new_password)
        entry_count = len(session.vault_file.entries)
    except VaultError as exc:
        _fail(str(exc))
    finally:
        session.lock()

    console.print(
        f"[green]Vault rekeyed successfully.[/green] "
        f"Rotated salt and re-encrypted {entry_count} entry/entries."
    )


@app.command("backup-export")
def cmd_backup_export(
    ctx: typer.Context,
    output_path: Annotated[Path, typer.Argument(help="Destination path for encrypted backup.")],
    vault: VaultOption = None,
    password_env: PasswordEnvOption = None,
) -> None:
    """Export an integrity-verified encrypted vault backup."""
    session = _open_session(ctx, vault, password_env)
    try:
        dest = export_encrypted_backup(session, output_path)
    except VaultError as exc:
        _fail(str(exc))
    finally:
        session.lock()

    console.print(f"[green]Exported encrypted backup[/green] to [bold]{dest}[/bold]")


@app.command("backup-import")
def cmd_backup_import(
    ctx: typer.Context,
    backup_path: Annotated[Path, typer.Argument(help="Path to the encrypted backup file.")],
    force: Annotated[
        bool,
        typer.Option("--force", "-f", help="Overwrite target vault if it already exists."),
    ] = False,
    vault: VaultOption = None,
    password_env: PasswordEnvOption = None,
) -> None:
    """Verify and restore an encrypted backup into the target vault path."""
    target_path = _resolve_vault_path(ctx, vault)
    password = _resolve_password(ctx, password_env, prompt_text="Backup master password")
    try:
        session = import_encrypted_backup(backup_path, target_path, password, overwrite=force)
        count = len(session.vault_file.entries)
        session.lock()
    except VaultError as exc:
        _fail(str(exc))

    console.print(
        f"[green]Imported {count} verified entry/entries[/green] into [bold]{target_path}[/bold]"
    )


@app.command("gen-password")
def cmd_gen_password(
    length: Annotated[int, typer.Option("--length", "-l", help="Password length.")] = 20,
    no_upper: Annotated[
        bool, typer.Option("--no-upper", help="Exclude uppercase letters.")
    ] = False,
    no_lower: Annotated[
        bool, typer.Option("--no-lower", help="Exclude lowercase letters.")
    ] = False,
    no_digits: Annotated[bool, typer.Option("--no-digits", help="Exclude digits.")] = False,
    no_symbols: Annotated[bool, typer.Option("--no-symbols", help="Exclude symbols.")] = False,
    exclude_ambiguous: Annotated[
        bool,
        typer.Option("--exclude-ambiguous", help="Exclude visually ambiguous characters."),
    ] = False,
    passphrase: Annotated[
        bool,
        typer.Option("--passphrase", "-p", help="Generate a multi-word passphrase instead."),
    ] = False,
    words: Annotated[int, typer.Option("--words", "-w", help="Number of words in passphrase.")] = 5,
    separator: Annotated[str, typer.Option("--separator", help="Passphrase word separator.")] = "-",
) -> None:
    """Generate a CSPRNG random password or multi-word passphrase."""
    try:
        if passphrase:
            result = generate_passphrase(words=words, separator=separator)
        else:
            result = generate_password(
                length=length,
                use_upper=not no_upper,
                use_lower=not no_lower,
                use_digits=not no_digits,
                use_symbols=not no_symbols,
                exclude_ambiguous=exclude_ambiguous,
            )
    except VaultError as exc:
        _fail(str(exc))

    console.print(result)


@app.command("info")
def cmd_info(
    ctx: typer.Context,
    vault: VaultOption = None,
) -> None:
    """Display vault cryptographic metadata and entry count without unlocking."""
    vault_path = _resolve_vault_path(ctx, vault)
    try:
        info = get_vault_info(vault_path)
    except VaultError as exc:
        _fail(str(exc))

    params = info.kdf_params
    kdf_summary = f"{info.kdf} (N={params.n}, r={params.r}, p={params.p})"
    key_salt_summary = f"{params.length * 8}-bit key / {params.salt_length * 8}-bit salt"
    lines = [
        f"[bold cyan]Vault Path:[/bold cyan]     {info.vault_path}",
        f"[bold cyan]Format Version:[/bold cyan] v{info.version}",
        f"[bold cyan]Cipher:[/bold cyan]         {info.cipher} (96-bit nonce + 128-bit auth tag)",
        f"[bold cyan]KDF:[/bold cyan]            {kdf_summary}",
        f"[bold cyan]Key / Salt:[/bold cyan]     {key_salt_summary}",
        f"[bold cyan]Entry Count:[/bold cyan]    {info.entry_count}",
        f"[bold cyan]Created At:[/bold cyan]     {info.created_at or '-'}",
        f"[bold cyan]Updated At:[/bold cyan]     {info.updated_at or '-'}",
    ]
    console.print(Panel("\n".join(lines), title="Vault Cryptographic Info", border_style="cyan"))
