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

from syrcrypt import __version__
from syrcrypt.client import Client
from syrcrypt.exceptions import PQCError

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

    typer.echo(f"[pqc] [OK] Public key  -> {pub_path}")
    typer.echo(f"[pqc] [OK] Private key -> {priv_path}")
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

    typer.echo(f"[pqc] [OK] Encrypted -> {out}")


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

    typer.echo(f"[pqc] [OK] Decrypted -> {out}")


@app.command("rotate")
def rotate(
    input_file: Annotated[
        Path,
        typer.Argument(
            help=".pqc encrypted file to rotate.",
            exists=True,
            readable=True,
        ),
    ],
    output_file: Annotated[
        Path,
        typer.Argument(help="Destination rotated .pqc file."),
    ],
    old_private_key: Annotated[
        Path,
        typer.Argument(
            help="Recipient's old private key file.",
            exists=True,
            readable=True,
        ),
    ],
    new_public_key: Annotated[
        Path,
        typer.Argument(
            help="Recipient's new public key file.",
            exists=True,
            readable=True,
        ),
    ],
    verbose: bool = _verbose_option,
) -> None:
    """Rotate the recipient key of a Version 3 .pqc file."""
    _configure_logging(verbose)
    typer.echo(f"[pqc] Rotating key for '{input_file}' …")

    client = Client()
    try:
        out = client.rotate_key(
            input_path=input_file,
            output_path=output_file,
            old_private_key_path=old_private_key,
            new_public_key_path=new_public_key,
        )
    except PQCError as exc:
        typer.echo(f"[pqc] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)
    except FileNotFoundError as exc:
        typer.echo(f"[pqc] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"[pqc] [OK] Rotated -> {out}")


# ---------------------------------------------------------------------------
# Daemon commands
# ---------------------------------------------------------------------------

@app.command("start")
def start(
    verbose: bool = _verbose_option,
) -> None:
    """Start the background SyrCrypt daemon (pqcd)."""
    _configure_logging(verbose)
    from syrcrypt.daemon.ipc import connect_client
    import subprocess
    import time
    
    # Check if already running
    try:
        conn = connect_client()
        conn.close()
        typer.echo("[pqc] Daemon (pqcd) is already running.")
        return
    except Exception:
        pass
        
    typer.echo("[pqc] Starting background daemon (pqcd) …")
    
    # Spawn background daemon process
    import sys
    from syrcrypt.daemon.ipc import get_ipc_dir
    try:
        log_path = get_ipc_dir() / "daemon.log"
        log_file = open(log_path, "a", encoding="utf-8")
        if sys.platform == "win32":
            # On Windows, we need DETACHED_PROCESS to fully detach the daemon
            # subprocess.CREATE_NEW_PROCESS_GROUP = 512
            # DETACHED_PROCESS = 8
            creationflags = 0x00000200 | 0x00000008
            subprocess.Popen(
                [sys.executable, "-u", "-m", "syrcrypt.daemon.daemon"],
                creationflags=creationflags,
                stdout=log_file,
                stderr=log_file,
                close_fds=False
            )
        else:
            subprocess.Popen(
                [sys.executable, "-u", "-m", "syrcrypt.daemon.daemon"],
                start_new_session=True,
                stdout=log_file,
                stderr=log_file,
                close_fds=True
            )
            
        # Give it a second to start and bind socket
        for _ in range(15):
            time.sleep(0.2)
            try:
                conn = connect_client()
                conn.close()
                typer.echo("[pqc] [OK] Daemon started successfully.")
                return
            except Exception:
                pass
        typer.echo("[pqc] ERROR: Daemon process was spawned, but did not respond to socket handshake.", err=True)
        raise typer.Exit(code=1)
    except Exception as e:
        typer.echo(f"[pqc] ERROR: Failed to spawn daemon process: {e}", err=True)
        raise typer.Exit(code=1)


@app.command("stop")
def stop(
    verbose: bool = _verbose_option,
) -> None:
    """Stop the running background SyrCrypt daemon (pqcd)."""
    _configure_logging(verbose)
    from syrcrypt.daemon.ipc import connect_client
    import json
    
    try:
        conn = connect_client()
    except Exception:
        typer.echo("[pqc] Daemon (pqcd) is not running.")
        return
        
    typer.echo("[pqc] Stopping daemon …")
    try:
        req = {
            "jsonrpc": "2.0",
            "method": "stop_daemon",
            "params": {},
            "id": 1
        }
        conn.sendall((json.dumps(req) + "\n").encode("utf-8"))
        # Read shutdown ack
        resp = conn.recv(1024).decode("utf-8").strip()
        conn.close()
        typer.echo("[pqc] [OK] Daemon stopped.")
    except Exception as e:
        typer.echo(f"[pqc] ERROR: Failed to stop daemon: {e}", err=True)
        raise typer.Exit(code=1)


@app.command("status")
def status(
    verbose: bool = _verbose_option,
) -> None:
    """Check the status of the background SyrCrypt daemon (pqcd)."""
    _configure_logging(verbose)
    from syrcrypt.daemon.ipc import connect_client, get_ipc_address
    
    address = get_ipc_address()
    try:
        conn = connect_client()
        conn.close()
        typer.echo(f"[pqc] Daemon (pqcd) is RUNNING. (IPC: {address})")
    except Exception:
        typer.echo(f"[pqc] Daemon (pqcd) is NOT running. (IPC: {address})")
        raise typer.Exit(code=1)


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
