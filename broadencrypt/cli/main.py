"""
BroadEncrypt — Command Line Interface.

Entry point registered as ``broadencrypt`` in pyproject.toml.

Commands
--------
broadencrypt genkey   Generate a new ML-KEM-768 keypair
broadencrypt encrypt  Encrypt a file into a .pqc container
broadencrypt decrypt  Decrypt a .pqc file

Usage examples::

    broadencrypt genkey --output-dir ./keys --name alice
    broadencrypt encrypt secret.txt secret.pqc keys/alice_public.key
    broadencrypt decrypt secret.pqc recovered.txt keys/alice_private.key
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Optional

import typer
from typing_extensions import Annotated

from broadencrypt import __version__
from broadencrypt.client import Client
from broadencrypt.exceptions import PQCError

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

app = typer.Typer(
    name="broadencrypt",
    help=(
        "BroadEncrypt — quantum-safe file encryption.\n\n"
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
    typer.echo(f"[broadencrypt] Generating ML-KEM-768 keypair …")

    client = Client()
    try:
        pub_path, priv_path = client.generate_keys(output_dir=output_dir, name=name)
    except PQCError as exc:
        typer.echo(f"[broadencrypt] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"[broadencrypt] [OK] Public key  -> {pub_path}")
    typer.echo(f"[broadencrypt] [OK] Private key -> {priv_path}")
    typer.echo("[broadencrypt] Done. Keep your private key safe!")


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
    typer.echo(f"[broadencrypt] Encrypting '{input_file}' …")

    client = Client()
    try:
        out = client.encrypt_file(
            input_path=input_file,
            output_path=output_file,
            public_key_path=public_key,
        )
    except PQCError as exc:
        typer.echo(f"[broadencrypt] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)
    except FileNotFoundError as exc:
        typer.echo(f"[broadencrypt] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"[broadencrypt] [OK] Encrypted -> {out}")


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
    typer.echo(f"[broadencrypt] Decrypting '{input_file}' …")

    client = Client()
    try:
        out = client.decrypt_file(
            input_path=input_file,
            output_path=output_file,
            private_key_path=private_key,
        )
    except PQCError as exc:
        typer.echo(f"[broadencrypt] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)
    except FileNotFoundError as exc:
        typer.echo(f"[broadencrypt] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"[broadencrypt] [OK] Decrypted -> {out}")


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
    typer.echo(f"[broadencrypt] Rotating key for '{input_file}' …")

    client = Client()
    try:
        out = client.rotate_key(
            input_path=input_file,
            output_path=output_file,
            old_private_key_path=old_private_key,
            new_public_key_path=new_public_key,
        )
    except PQCError as exc:
        typer.echo(f"[broadencrypt] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)
    except FileNotFoundError as exc:
        typer.echo(f"[broadencrypt] ERROR: {exc}", err=True)
        raise typer.Exit(code=1)

    typer.echo(f"[broadencrypt] [OK] Rotated -> {out}")


# ---------------------------------------------------------------------------
# Daemon commands
# ---------------------------------------------------------------------------

@app.command("start")
def start(
    verbose: bool = _verbose_option,
) -> None:
    """Start the background BroadEncrypt daemon (pqcd)."""
    _configure_logging(verbose)
    from broadencrypt.daemon.ipc import connect_client
    import subprocess
    import time
    
    # Check if already running
    try:
        conn = connect_client()
        conn.close()
        typer.echo("[broadencrypt] Daemon (broadencryptd) is already running.")
        return
    except Exception:
        pass
        
    typer.echo("[broadencrypt] Starting background daemon (broadencryptd) …")
    
    # Spawn background daemon process
    import sys
    from broadencrypt.daemon.ipc import get_ipc_dir
    try:
        log_path = get_ipc_dir() / "daemon.log"
        if sys.platform == "win32":
            # CREATE_NO_WINDOW (0x08000000): run without a console window.
            # CREATE_BREAKAWAY_FROM_JOB (0x01000000): break away from the parent
            # terminal's Windows Job Object so the daemon survives after the
            # parent process exits (terminals set JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE).
            # We must redirect stdout/stderr to the log file (not DEVNULL) because
            # the oqs C library writes to stderr at startup and DEVNULL for a
            # C-level file descriptor causes a crash/silent exit on Windows.
            CREATE_NO_WINDOW = 0x08000000
            CREATE_BREAKAWAY_FROM_JOB = 0x01000000
            log_file = open(log_path, "a", encoding="utf-8")
            subprocess.Popen(
                [
                    sys.executable, "-u", "-m", "broadencrypt.daemon.daemon",
                    "--log", str(log_path),
                ],
                creationflags=CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB,
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=log_file,
                close_fds=False,
            )
            log_file.close()
        else:
            log_file = open(log_path, "a", encoding="utf-8")
            subprocess.Popen(
                [sys.executable, "-u", "-m", "broadencrypt.daemon.daemon"],
                start_new_session=True,
                stdout=log_file,
                stderr=log_file,
                close_fds=True,
            )
            
        # Give it a second to start and bind socket
        for _ in range(15):
            time.sleep(0.2)
            try:
                conn = connect_client()
                conn.close()
                typer.echo("[broadencrypt] [OK] Daemon started successfully.")
                return
            except Exception:
                pass
        typer.echo("[broadencrypt] ERROR: Daemon process was spawned, but did not respond to socket handshake.", err=True)
        raise typer.Exit(code=1)
    except Exception as e:
        typer.echo(f"[broadencrypt] ERROR: Failed to spawn daemon process: {e}", err=True)
        raise typer.Exit(code=1)


@app.command("stop")
def stop(
    verbose: bool = _verbose_option,
) -> None:
    """Stop the running background BroadEncrypt daemon (pqcd)."""
    _configure_logging(verbose)
    from broadencrypt.daemon.ipc import connect_client
    import json
    
    try:
        conn = connect_client()
    except Exception:
        typer.echo("[broadencrypt] Daemon (broadencryptd) is not running.")
        return
        
    typer.echo("[broadencrypt] Stopping daemon …")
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
        typer.echo("[broadencrypt] [OK] Daemon stopped.")
    except Exception as e:
        typer.echo(f"[broadencrypt] ERROR: Failed to stop daemon: {e}", err=True)
        raise typer.Exit(code=1)


@app.command("status")
def status(
    verbose: bool = _verbose_option,
) -> None:
    """Check the status of the background BroadEncrypt daemon (pqcd)."""
    _configure_logging(verbose)
    from broadencrypt.daemon.ipc import connect_client, get_ipc_address
    
    address = get_ipc_address()
    try:
        conn = connect_client()
        conn.close()
        typer.echo(f"[broadencrypt] Daemon (broadencryptd) is RUNNING. (IPC: {address})")
    except Exception:
        typer.echo(f"[broadencrypt] Daemon (broadencryptd) is NOT running. (IPC: {address})")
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
            help="Enterprise server URL (e.g. https://corp.broadencrypt.com).",
        ),
    ],
    org_token: Annotated[
        str,
        typer.Option(
            "--org-token",
            "-t",
            help="Organisation token provided by your BroadEncrypt admin.",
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
    """Register this device with a BroadEncrypt Enterprise Management Server."""
    import json
    import socket as _socket
    import urllib.request
    import urllib.error

    _configure_logging(verbose)

    hostname = device_name or _socket.gethostname()
    server = server.rstrip("/")

    typer.echo(f"[broadencrypt] Registering device '{hostname}' with {server} …")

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
        typer.echo(f"[broadencrypt] ERROR: Server returned HTTP {exc.code}: {exc.reason}", err=True)
        raise typer.Exit(code=1)
    except Exception as exc:
        typer.echo(f"[broadencrypt] ERROR: Could not reach enterprise server: {exc}", err=True)
        raise typer.Exit(code=1)

    device_token = body.get("device_token")
    device_id = body.get("device_id")
    if not device_token:
        typer.echo("[broadencrypt] ERROR: Server response missing device_token.", err=True)
        raise typer.Exit(code=1)

    # Write enterprise config to ~/.broadencrypt/enterprise.json
    from broadencrypt.daemon.ipc import get_ipc_dir
    cfg_path = get_ipc_dir() / "enterprise.json"
    cfg = {
        "server_url": server,
        "device_id": device_id,
        "device_token": device_token,
        "org_token": org_token,
        "hostname": hostname,
    }
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    typer.echo(f"[broadencrypt] [OK] Device registered! ID: {device_id}")
    typer.echo(f"[broadencrypt] Enterprise config saved to {cfg_path}")
    typer.echo("[broadencrypt] Restart the daemon to activate enterprise reporting: broadencrypt stop && broadencrypt start")


# ---------------------------------------------------------------------------
# Version callback
# ---------------------------------------------------------------------------


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"broadencrypt version {__version__}")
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
    """BroadEncrypt CLI — quantum-safe local file encryption."""


if __name__ == "__main__":
    app()
