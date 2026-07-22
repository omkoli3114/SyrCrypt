"""
PQC Secure — Local IPC Layer.

Handles platform-dependent local communication:
- UNIX domain sockets on POSIX.
- TCP loopback with secure token handshake on Windows.
"""

from __future__ import annotations

import hmac
import logging
import os
import secrets
import socket
import subprocess
import sys
from pathlib import Path

from broadencrypt.exceptions import PQCError

logger = logging.getLogger(__name__)

PORT = 27937


class PQCDaemonError(PQCError):
    """Raised on socket communication or daemon connection failures."""
    pass


def get_ipc_dir() -> Path:
    """Get the local ~/.broadencrypt configuration directory, creating it securely."""
    ipc_dir = Path.home() / ".broadencrypt"
    try:
        ipc_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            ipc_dir.chmod(0o700)
    except Exception as e:
        logger.warning("Failed to create secure ~/.broadencrypt directory: %s", e)
    return ipc_dir


def get_token() -> str:
    """Load or generate the local session authentication token."""
    ipc_dir = get_ipc_dir()
    token_file = ipc_dir / "token"
    
    if token_file.exists():
        try:
            return token_file.read_text("utf-8").strip()
        except OSError as e:
            logger.warning("Failed to read token file: %s", e)
            
    # Generate new secure token
    token = secrets.token_hex(32)
    try:
        token_file.write_text(token, "utf-8")
        if os.name == "posix":
            token_file.chmod(0o600)
        elif sys.platform == "win32":
            # SEC-WIN-01: Restrict token file to current user only using icacls
            try:
                username = os.environ.get("USERNAME", "")
                subprocess.run(
                    ["icacls", str(token_file), "/inheritance:r", "/grant:r", f"{username}:(R,W)"],
                    check=True, capture_output=True
                )
            except Exception as acl_err:
                logger.warning("Failed to set Windows ACL on token file: %s", acl_err)
    except OSError as e:
        logger.warning("Failed to write token file: %s", e)
    return token


def get_ipc_address() -> str | tuple[str, int]:
    """Get the platform-specific socket address/port binding."""
    if sys.platform == "win32":
        return ("127.0.0.1", PORT)
    else:
        ipc_dir = get_ipc_dir()
        return str(ipc_dir / "broadencrypt.sock")


def get_socket_type() -> int:
    """Return AF_UNIX or AF_INET based on platform."""
    if sys.platform == "win32":
        return socket.AF_INET
    else:
        return socket.AF_UNIX


def connect_client() -> socket.socket:
    """Connect to the pqcd daemon and perform the security token handshake."""
    address = get_ipc_address()
    socket_type = get_socket_type()
    token = get_token()

    client = socket.socket(socket_type, socket.SOCK_STREAM)
    try:
        client.connect(address)
    except Exception as e:
        client.close()
        raise PQCDaemonError(
            f"Could not connect to BroadEncrypt daemon (pqcd). "
            f"Is it running? (Error: {e})"
        ) from e

    try:
        # Step 1: Send authorization handshake token
        client.sendall(f"{token}\n".encode("utf-8"))
        
        # Step 2: Read handshake response
        resp_bytes = client.recv(1024)
        if not resp_bytes:
            raise PQCDaemonError("Daemon closed connection during handshake.")
            
        resp = resp_bytes.decode("utf-8").strip()
        if resp != "OK":
            raise PQCDaemonError(f"Daemon rejected connection: {resp}")
            
        return client
    except Exception as e:
        client.close()
        if isinstance(e, PQCDaemonError):
            raise e
        raise PQCDaemonError(f"Daemon handshake failed: {e}") from e


def accept_client(server_socket: socket.socket, expected_token: str) -> socket.socket | None:
    """Accept an incoming connection and validate the handshake token."""
    try:
        conn, addr = server_socket.accept()
    except Exception:
        return None

    try:
        conn.settimeout(2.0)  # Prevent hanging socket attacks
        # Read the token line
        data = b""
        while b"\n" not in data and len(data) < 100:
            chunk = conn.recv(1)
            if not chunk:
                break
            data += chunk
            
        token = data.decode("utf-8").strip()
        # SEC-01: Use constant-time comparison to prevent timing oracle attacks
        if hmac.compare_digest(token.encode("utf-8"), expected_token.encode("utf-8")):
            conn.sendall(b"OK\n")
            conn.settimeout(None)  # Reset timeout for normal communication
            return conn
        else:
            logger.warning("Rejected unauthorized client connection from %s", addr)
            conn.sendall(b"ERROR: Unauthorized\n")
            conn.close()
            return None
    except Exception as e:
        logger.error("Error during client handshake verification: %s", e)
        try:
            conn.close()
        except Exception:
            pass
        return None
