"""
SyrCrypt — Command Line Interface.

Entry point registered as ``syrcrypt`` in pyproject.toml.

Commands
--------
syrcrypt genkey   Generate a new ML-KEM-768 keypair
syrcrypt encrypt  Encrypt a file into a .pqc container
syrcrypt decrypt  Decrypt a .pqc file

Usage examples::

    syrcrypt genkey --output-dir ./keys --name alice
    syrcrypt encrypt secret.txt secret.pqc keys/alice_public.key
    syrcrypt decrypt secret.pqc recovered.txt keys/alice_private.key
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
    name="syrcrypt",
    help=(
        "SyrCrypt — quantum-safe file encryption.\n\n"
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
    typer.echo(f"[syrcrypt] Generating ML-KEM-768 keypair …")

    client = Client()
    try:
        pub_path, priv_path = client.generate_keys(output_dir=output_dir, name=name)
    except PQCError as exc:
        typer.echo(f"[syrcrypt] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"[syrcrypt] [OK] Public key  -> {pub_path}")
    typer.echo(f"[syrcrypt] [OK] Private key -> {priv_path}")
    typer.echo("[syrcrypt] Done. Keep your private key safe!")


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
    typer.echo(f"[syrcrypt] Encrypting '{input_file}' …")

    client = Client()
    try:
        out = client.encrypt_file(
            input_path=input_file,
            output_path=output_file,
            public_key_path=public_key,
        )
    except PQCError as exc:
        typer.echo(f"[syrcrypt] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)
    except FileNotFoundError as exc:
        typer.echo(f"[syrcrypt] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"[syrcrypt] [OK] Encrypted -> {out}")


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
    typer.echo(f"[syrcrypt] Decrypting '{input_file}' …")

    client = Client()
    try:
        out = client.decrypt_file(
            input_path=input_file,
            output_path=output_file,
            private_key_path=private_key,
        )
    except PQCError as exc:
        typer.echo(f"[syrcrypt] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)
    except FileNotFoundError as exc:
        typer.echo(f"[syrcrypt] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"[syrcrypt] [OK] Decrypted -> {out}")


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
    typer.echo(f"[syrcrypt] Rotating key for '{input_file}' …")

    client = Client()
    try:
        out = client.rotate_key(
            input_path=input_file,
            output_path=output_file,
            old_private_key_path=old_private_key,
            new_public_key_path=new_public_key,
        )
    except PQCError as exc:
        typer.echo(f"[syrcrypt] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)
    except FileNotFoundError as exc:
        typer.echo(f"[syrcrypt] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"[syrcrypt] [OK] Rotated -> {out}")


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
        typer.echo("[syrcrypt] Daemon (syrcryptd) is already running.")
        return
    except Exception:
        pass
        
    typer.echo("[syrcrypt] Starting background daemon (syrcryptd) …")
    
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
                typer.echo("[syrcrypt] [OK] Daemon started successfully.")
                return
            except Exception:
                pass
        typer.echo("[syrcrypt] ERROR: Daemon process was spawned, but did not respond to socket handshake.", err=True)
        raise typer.Exit(code=1)
    except Exception as e:
        typer.echo(f"[syrcrypt] ERROR: Failed to spawn daemon process: {e}", err=True)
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
        typer.echo("[syrcrypt] Daemon (syrcryptd) is not running.")
        return
        
    typer.echo("[syrcrypt] Stopping daemon …")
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
        typer.echo("[syrcrypt] [OK] Daemon stopped.")
    except Exception as e:
        typer.echo(f"[syrcrypt] ERROR: Failed to stop daemon: {e}", err=True)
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
        typer.echo(f"[syrcrypt] Daemon (syrcryptd) is RUNNING. (IPC: {address})")
    except Exception:
        typer.echo(f"[syrcrypt] Daemon (syrcryptd) is NOT running. (IPC: {address})")
        raise typer.Exit(code=1)


# ---------------------------------------------------------------------------
# Enterprise registration command
# ---------------------------------------------------------------------------

@app.command("register")
def register(
    server: Annotated[
        str,
        typer.Option(
            "--server",
            "-s",
            help="Enterprise server URL (e.g. https://corp.syrcrypt.com).",
        ),
    ],
    org_token: Annotated[
        str,
        typer.Option(
            "--org-token",
            "-t",
            help="Organisation token provided by your SyrCrypt admin.",
        ),
    ],
    device_name: Annotated[
        Optional[str],
        typer.Option(
            "--name",
            "-n",
            help="Human-readable device name (defaults to hostname).",
        ),
    ] = None,
    verbose: bool = _verbose_option,
) -> None:
    """Register this device with a SyrCrypt Enterprise Management Server."""
    import json
    import socket as _socket
    import urllib.request
    import urllib.error

    _configure_logging(verbose)

    hostname = device_name or _socket.gethostname()
    server = server.rstrip("/")

    typer.echo(f"[syrcrypt] Registering device '{hostname}' with {server} …")

    payload = json.dumps({
        "org_token": org_token,
        "hostname": hostname,
    }).encode("utf-8")

    req = urllib.request.Request(
        f"{server}/api/v1/devices/register",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        typer.echo(f"[syrcrypt] ERROR: Server returned HTTP {exc.code}: {exc.reason}", err=True)
        raise typer.Exit(code=1)
    except Exception as exc:
        typer.echo(f"[syrcrypt] ERROR: Could not reach enterprise server: {exc}", err=True)
        raise typer.Exit(code=1)

    device_token = body.get("device_token")
    device_id = body.get("device_id")
    if not device_token:
        typer.echo("[syrcrypt] ERROR: Server response missing device_token.", err=True)
        raise typer.Exit(code=1)

    # Write enterprise config to ~/.syrcrypt/enterprise.json
    from syrcrypt.daemon.ipc import get_ipc_dir
    cfg_path = get_ipc_dir() / "enterprise.json"
    cfg = {
        "server_url": server,
        "device_id": device_id,
        "device_token": device_token,
        "org_token": org_token,
        "hostname": hostname,
    }
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    typer.echo(f"[syrcrypt] [OK] Device registered! ID: {device_id}")
    typer.echo(f"[syrcrypt] Enterprise config saved to {cfg_path}")
    typer.echo("[syrcrypt] Restart the daemon to activate enterprise reporting: syrcrypt stop && syrcrypt start")


# ---------------------------------------------------------------------------
# Version callback
# ---------------------------------------------------------------------------


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"syrcrypt version {__version__}")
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
    """SyrCrypt CLI — quantum-safe local file encryption."""


if __name__ == "__main__":
    app()
