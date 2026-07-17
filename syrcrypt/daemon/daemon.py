"""
PQC Secure — Cryptographic Runtime Daemon (pqcd).

Listens on platform-specific local sockets/named pipes and executes JSON-RPC requests.
"""

from __future__ import annotations

import json
import logging
import socket
import sys
import threading
from pathlib import Path

from syrcrypt.daemon.engine import SyrCryptEngine
from syrcrypt.daemon.ipc import accept_client, get_ipc_address, get_socket_type, get_token, PORT

logger = logging.getLogger(__name__)


class PQCServer:
    """Multithreaded local daemon listening for cryptographic requests."""

    def __init__(self) -> None:
        self.engine = SyrCryptEngine()
        self.address = get_ipc_address()
        self.socket_type = get_socket_type()
        self.token = get_token()
        
        self.server_socket: socket.socket | None = None
        self.is_running = False
        self.threads: list[threading.Thread] = []

    def start(self) -> None:
        """Bind socket and start accepting connections in a background thread."""
        if self.is_running:
            logger.warning("Daemon is already running.")
            return

        self.server_socket = socket.socket(self.socket_type, socket.SOCK_STREAM)
        if self.socket_type == socket.AF_INET:
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        else:
            # POSIX clean up previous stale socket file
            if isinstance(self.address, str) and Path(self.address).exists():
                try:
                    Path(self.address).unlink()
                except OSError:
                    pass

        try:
            self.server_socket.bind(self.address)
            self.server_socket.listen(10)
            self.is_running = True
            logger.info("pqcd listening on %s", self.address)
        except Exception as e:
            self.server_socket.close()
            self.server_socket = None
            raise RuntimeError(f"Failed to bind daemon socket: {e}")

        # Start accept loop thread
        t = threading.Thread(target=self._accept_loop, daemon=True)
        t.start()
        self.threads.append(t)

    def stop(self) -> None:
        """Close listener socket and gracefully terminate all active connections."""
        self.is_running = False
        if self.server_socket:
            try:
                # Trigger accept timeout or close
                self.server_socket.close()
            except Exception:
                pass
            self.server_socket = None

        # Clean POSIX socket file
        if self.socket_type == socket.AF_UNIX and isinstance(self.address, str):
            if Path(self.address).exists():
                try:
                    Path(self.address).unlink()
                except OSError:
                    pass
        logger.info("pqcd stopped.")

    def _accept_loop(self) -> None:
        while self.is_running:
            if not self.server_socket:
                break
            conn = accept_client(self.server_socket, self.token)
            if conn:
                t = threading.Thread(target=self._client_handler, args=(conn,), daemon=True)
                t.start()
                self.threads.append(t)

    def _client_handler(self, conn: socket.socket) -> None:
        try:
            rfile = conn.makefile("r", encoding="utf-8")
            wfile = conn.makefile("w", encoding="utf-8")
            
            for line in rfile:
                if not line.strip():
                    continue
                try:
                    req = json.loads(line)
                    resp = self._dispatch(req)
                    wfile.write(json.dumps(resp) + "\n")
                    wfile.flush()
                except json.JSONDecodeError:
                    err_resp = {
                        "jsonrpc": "2.0",
                        "error": {"code": -32700, "message": "Parse error"},
                        "id": None
                    }
                    wfile.write(json.dumps(err_resp) + "\n")
                    wfile.flush()
        except Exception as e:
            logger.error("Client connection handler error: %s", e)
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _dispatch(self, req: dict) -> dict:
        """Route JSON-RPC request to the engine methods."""
        req_id = req.get("id")
        method = req.get("method")
        params = req.get("params", {})

        response = {
            "jsonrpc": "2.0",
            "id": req_id
        }

        # Safe system/daemon command handling
        if method == "stop_daemon":
            logger.info("Received daemon stop request.")
            self.is_running = False
            response["result"] = "Stopping daemon"
            return response

        # Cryptographic execution methods
        try:
            if method == "generate_keys":
                pub, priv = self.engine.generate_keys(
                    output_dir=params.get("output_dir", "."),
                    name=params.get("name")
                )
                response["result"] = {"public_key_path": pub, "private_key_path": priv}
            elif method == "encrypt_file":
                out = self.engine.encrypt_file(
                    input_path=params.get("input_path"),
                    output_path=params.get("output_path"),
                    public_key_path=params.get("public_key_path"),
                    max_file_size=params.get("max_file_size"),
                    stream_threshold=params.get("stream_threshold")
                )
                response["result"] = out
            elif method == "decrypt_file":
                out = self.engine.decrypt_file(
                    input_path=params.get("input_path"),
                    output_path=params.get("output_path"),
                    private_key_path=params.get("private_key_path"),
                    max_file_size=params.get("max_file_size")
                )
                response["result"] = out
            elif method == "rotate_key":
                out = self.engine.rotate_key(
                    input_path=params.get("input_path"),
                    output_path=params.get("output_path"),
                    old_private_key_path=params.get("old_private_key_path"),
                    new_public_key_path=params.get("new_public_key_path")
                )
                response["result"] = out
            elif method == "list_keys":
                from pathlib import Path
                ipc_dir = Path.home() / ".syrcrypt"
                keys = []
                if ipc_dir.exists():
                    for f in ipc_dir.glob("*.key"):
                        keys.append({
                            "name": f.stem.replace("_public", "").replace("_private", ""),
                            "path": str(f.resolve()),
                            "type": "public" if f.name.endswith("_public.key") else "private"
                        })
                response["result"] = keys
            else:
                response["error"] = {
                    "code": -32601,
                    "message": f"Method not found: '{method}'"
                }
        except Exception as exc:
            logger.error("Exception during method execution: %s", exc, exc_info=True)
            response["error"] = {
                "code": -32603,
                "message": str(exc),
                "type": exc.__class__.__name__
            }

        return response


def run_daemon() -> None:
    """Blocking entry point to run the daemon server."""
    logging.basicConfig(level=logging.INFO)
    server = PQCServer()
    try:
        server.start()
        # Keep main thread alive
        while server.is_running:
            server.threads[0].join(timeout=1.0)
    except KeyboardInterrupt:
        pass
    except Exception as e:
        logger.fatal("pqcd daemon failure: %s", e)
        sys.exit(1)
    finally:
        server.stop()


if __name__ == "__main__":
    run_daemon()
