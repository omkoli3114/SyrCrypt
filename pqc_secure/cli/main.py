"""
PQC Secure — Command Line Interface.

Entry point registered as ``pqc`` in pyproject.toml.

Commands
--------
pqc genkey   Generate a new ML-KEM-768 keypair
pqc encrypt  Encrypt a file into a .pqc container
pqc decrypt  Decrypt a .pqc file

Usage examples::

    pqc genkey --output-dir ./keys --name alice
    pqc encrypt secret.txt secret.pqc keys/alice_public.key
    pqc decrypt secret.pqc recovered.txt keys/alice_private.key
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Optional

import typer
from typing_extensions import Annotated

from pqc_secure import __version__
from pqc_secure.client import Client
from pqc_secure.exceptions import PQCError

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

app = typer.Typer(
    name="pqc",
    help=(
        "PQC Secure — quantum-safe file encryption.\n\n"
        "All cryptography runs locally on your machine using ML-KEM-768 + AES-256-GCM."
    ),
    no_args_is_help=True,
    add_completion=False,
)

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(levelname)s  %(name)s: %(message)s",
    )


# ---------------------------------------------------------------------------
# Shared options
# ---------------------------------------------------------------------------

_verbose_option = typer.Option(
    False,
    "--verbose",
    "-v",
    help="Enable debug logging.",
)

# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


@app.command("genkey")
def genkey(
    output_dir: Annotated[
        Path,
        typer.Option(
            "--output-dir",
            "-o",
            help="Directory to write the keypair into.",
            show_default=True,
        ),
    ] = Path("."),
    name: Annotated[
        str,
        typer.Option(
            "--name",
            "-n",
            help="Base name for the key files (e.g. 'alice' → alice_public.key / alice_private.key).",
            show_default=True,
        ),
    ] = "key",
    verbose: bool = _verbose_option,
) -> None:
    """Generate a new ML-KEM-768 keypair."""
    _configure_logging(verbose)
    typer.echo(f"[pqc] Generating ML-KEM-768 keypair …")

    client = Client()
    try:
        pub_path, priv_path = client.generate_keys(output_dir=output_dir, name=name)
    except PQCError as exc:
        typer.echo(f"[pqc] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"[pqc] ✓ Public key  → {pub_path}")
    typer.echo(f"[pqc] ✓ Private key → {priv_path}")
    typer.echo("[pqc] Done. Keep your private key safe!")


@app.command("encrypt")
def encrypt(
    input_file: Annotated[
        Path,
        typer.Argument(help="Plaintext file to encrypt.", exists=True, readable=True),
    ],
    output_file: Annotated[
        Path,
        typer.Argument(help="Destination .pqc output file."),
    ],
    public_key: Annotated[
        Path,
        typer.Argument(
            help="Recipient's public key file.",
            exists=True,
            readable=True,
        ),
    ],
    verbose: bool = _verbose_option,
) -> None:
    """Encrypt INPUT_FILE into a self-contained .pqc container."""
    _configure_logging(verbose)
    typer.echo(f"[pqc] Encrypting '{input_file}' …")

    client = Client()
    try:
        out = client.encrypt_file(
            input_path=input_file,
            output_path=output_file,
            public_key_path=public_key,
        )
    except PQCError as exc:
        typer.echo(f"[pqc] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)
    except FileNotFoundError as exc:
        typer.echo(f"[pqc] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"[pqc] ✓ Encrypted → {out}")


@app.command("decrypt")
def decrypt(
    input_file: Annotated[
        Path,
        typer.Argument(
            help=".pqc encrypted file to decrypt.",
            exists=True,
            readable=True,
        ),
    ],
    output_file: Annotated[
        Path,
        typer.Argument(help="Destination file for the decrypted output."),
    ],
    private_key: Annotated[
        Path,
        typer.Argument(
            help="Recipient's private key file.",
            exists=True,
            readable=True,
        ),
    ],
    verbose: bool = _verbose_option,
) -> None:
    """Decrypt a .pqc file using a private key."""
    _configure_logging(verbose)
    typer.echo(f"[pqc] Decrypting '{input_file}' …")

    client = Client()
    try:
        out = client.decrypt_file(
            input_path=input_file,
            output_path=output_file,
            private_key_path=private_key,
        )
    except PQCError as exc:
        typer.echo(f"[pqc] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)
    except FileNotFoundError as exc:
        typer.echo(f"[pqc] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"[pqc] ✓ Decrypted → {out}")


# ---------------------------------------------------------------------------
# Version callback
# ---------------------------------------------------------------------------


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"pqc-secure version {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        Optional[bool],
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show version and exit.",
        ),
    ] = None,
) -> None:
    """PQC Secure CLI — quantum-safe local file encryption."""


if __name__ == "__main__":
    app()
