"""
BroadEncrypt — High-level developer API (Client Proxy).

This module exposes :class:`Client`, the primary entry point for the SDK.
All cryptographic operations are routed to the background broadencryptd daemon.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from broadencrypt.exceptions import PQCError
from broadencrypt.daemon.ipc import connect_client, PQCDaemonError

logger = logging.getLogger(__name__)


def _send_request(method: str, params: dict) -> any:
    """Send JSON-RPC request to the daemon over socket IPC and return result."""
    conn = connect_client()
    try:
        req = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": 1
        }
        conn.sendall((json.dumps(req) + "\n").encode("utf-8"))
        
        # Read response line-by-line
        rfile = conn.makefile("r", encoding="utf-8")
        resp_line = rfile.readline().strip()
        if not resp_line:
            raise PQCDaemonError("Daemon closed connection without response.")
            
        resp = json.loads(resp_line)
        if "error" in resp:
            err = resp["error"]
            exc_type = err.get("type")
            msg = err.get("message")
            
            import broadencrypt.exceptions as pqc_exc
            if exc_type == "FileNotFoundError":
                raise FileNotFoundError(msg)
            elif exc_type == "PermissionError":
                raise PermissionError(msg)
            elif exc_type == "OSError":
                raise OSError(msg)
            elif exc_type and hasattr(pqc_exc, str(exc_type)):
                raise getattr(pqc_exc, str(exc_type))(msg)
            else:
                raise PQCError(f"Daemon error: {msg} (Code: {err.get('code')})")
        return resp.get("result")
    finally:
        conn.close()


class Client:
    """
    BroadEncrypt SDK client.

    Acts as an IPC proxy requesting operations from the background broadencryptd daemon.
    """

    def __init__(self, key_name: str = "key", **kwargs) -> None:
        self._key_name = key_name

    def generate_keys(self, output_dir: str | Path = ".", name: str | None = None) -> tuple[Path, Path]:
        """Generate keypair via background daemon."""
        res = _send_request("generate_keys", {
            "output_dir": str(Path(output_dir).resolve()),
            "name": name
        })
        return Path(res["public_key_path"]), Path(res["private_key_path"])

    def encrypt_file(self, input_path: str | Path, output_path: str | Path, public_key_path: str | Path) -> Path:
        """Encrypt file via background daemon."""
        res = _send_request("encrypt_file", {
            "input_path": str(Path(input_path).resolve()),
            "output_path": str(Path(output_path).resolve()),
            "public_key_path": str(Path(public_key_path).resolve())
        })
        return Path(res)

    def decrypt_file(self, input_path: str | Path, output_path: str | Path, private_key_path: str | Path) -> Path:
        """Decrypt file via background daemon."""
        res = _send_request("decrypt_file", {
            "input_path": str(Path(input_path).resolve()),
            "output_path": str(Path(output_path).resolve()),
            "private_key_path": str(Path(private_key_path).resolve())
        })
        return Path(res)

    def rotate_key(
        self,
        input_path: str | Path,
        output_path: str | Path,
        old_private_key_path: str | Path,
        new_public_key_path: str | Path
    ) -> Path:
        """Rotate key via background daemon."""
        res = _send_request("rotate_key", {
            "input_path": str(Path(input_path).resolve()),
            "output_path": str(Path(output_path).resolve()),
            "old_private_key_path": str(Path(old_private_key_path).resolve()),
            "new_public_key_path": str(Path(new_public_key_path).resolve())
        })
        return Path(res)
