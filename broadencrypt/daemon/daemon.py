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

from broadencrypt.daemon.engine import BroadEncryptEngine
from broadencrypt.daemon.ipc import accept_client, get_ipc_address, get_socket_type, get_token, PORT
from broadencrypt.daemon.enterprise_agent import EnterpriseAgent, load_enterprise_config

logger = logging.getLogger(__name__)


class PQCServer:
    """Multithreaded local daemon listening for cryptographic requests."""

    def __init__(self) -> None:
        self.engine = BroadEncryptEngine()
        self.address = get_ipc_address()
        self.socket_type = get_socket_type()
        self.token = get_token()
        
        self.server_socket: socket.socket | None = None
        self.is_running = False
        self.threads: list[threading.Thread] = []

        # Enterprise agent — None for offline/community users
        self._enterprise_agent: EnterpriseAgent | None = None
        cfg = load_enterprise_config()
        if cfg:
            self._enterprise_agent = EnterpriseAgent(cfg)
            logger.info("Enterprise agent configured for server: %s", cfg.get("server_url"))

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

        # Start enterprise agent if configured
        if self._enterprise_agent:
            self._enterprise_agent.start()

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

        # Clean POSIX socket file — AF_UNIX does not exist on Windows, guard with hasattr
        if hasattr(socket, "AF_UNIX") and self.socket_type == socket.AF_UNIX and isinstance(self.address, str):
            if Path(self.address).exists():
                try:
                    Path(self.address).unlink()
                except OSError:
                    pass
        if self._enterprise_agent:
            self._enterprise_agent.stop()
        logger.info("broadencryptd stopped.")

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
                self._record_audit("genkey")
            elif method == "encrypt_file":
                out = self.engine.encrypt_file(
                    input_path=params.get("input_path"),
                    output_path=params.get("output_path"),
                    public_key_path=params.get("public_key_path"),
                    max_file_size=params.get("max_file_size"),
                    stream_threshold=params.get("stream_threshold")
                )
                response["result"] = out
                self._record_audit("encrypt", file_path=params.get("input_path"))
            elif method == "decrypt_file":
                out = self.engine.decrypt_file(
                    input_path=params.get("input_path"),
                    output_path=params.get("output_path"),
                    private_key_path=params.get("private_key_path"),
                    max_file_size=params.get("max_file_size")
                )
                response["result"] = out
                self._record_audit("decrypt", file_path=params.get("input_path"))
            elif method == "rotate_key":
                out = self.engine.rotate_key(
                    input_path=params.get("input_path"),
                    output_path=params.get("output_path"),
                    old_private_key_path=params.get("old_private_key_path"),
                    new_public_key_path=params.get("new_public_key_path")
                )
                response["result"] = out
                self._record_audit("rotate", file_path=params.get("input_path"))
            elif method == "list_keys":
                from pathlib import Path
                ipc_dir = Path.home() / ".broadencrypt"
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
            self._record_audit(method, status="error", detail=str(exc))
            response["error"] = {
                "code": -32603,
                "message": str(exc),
                "type": exc.__class__.__name__
            }

        return response

    def _record_audit(
        self,
        event_type: str,
        file_path: str | None = None,
        status: str = "success",
        detail: str | None = None,
    ) -> None:
        """Forward an audit event to the enterprise agent (no-op if not configured)."""
        if self._enterprise_agent:
            self._enterprise_agent.record_event(event_type, file_path, status, detail)


def run_daemon(log_path: str | None = None) -> None:
    """Blocking entry point to run the daemon server."""
    handlers: list[logging.Handler] = []
    if log_path:
        # When spawned with DEVNULL stdio (Windows background mode), write log to file
        handlers.append(logging.FileHandler(log_path, encoding="utf-8"))
    else:
        handlers.append(logging.StreamHandler())
    logging.basicConfig(level=logging.INFO, handlers=handlers,
                        format="%(levelname)s:%(name)s:%(message)s")
    server = PQCServer()
    stop_event = threading.Event()
    try:
        server.start()
        # Keep main thread alive until is_running is cleared (e.g. stop_daemon RPC)
        while server.is_running:
            stop_event.wait(timeout=1.0)
    except KeyboardInterrupt:
        pass
    except Exception as e:
        logger.fatal("broadencryptd daemon failure: %s", e)
        sys.exit(1)
    finally:
        server.stop()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--log", default=None, help="Path to log file (used when spawned with DEVNULL stdio)")
    args, _ = parser.parse_known_args()
    run_daemon(log_path=args.log)

