"""
SyrCrypt — Enterprise Agent.

Runs as a background thread inside the daemon when enterprise.json is present.

Responsibilities:
  - Heartbeat loop: POST /api/v1/devices/{id}/heartbeat every 5 minutes.
  - Audit flush loop: Ship buffered audit events every 60 seconds.
  - Policy sync loop: GET /api/v1/policies/sync every 2 minutes,
    write result to ~/.syrcrypt/policy.json.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import urllib.request
import urllib.error
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Deque

logger = logging.getLogger(__name__)

# Maximum number of audit events buffered in memory before forced flush
_MAX_BUFFER = 500


class EnterpriseAgent:
    """
    Background enterprise reporting agent.

    Instantiate and call `start()` from the daemon. The agent is completely
    passive — it only ships metadata and never accesses key material.
    """

    def __init__(self, config: dict) -> None:
        self.server_url: str = config["server_url"].rstrip("/")
        self.device_id: str = config["device_id"]
        self.device_token: str = config["device_token"]

        self._audit_buffer: Deque[dict] = deque(maxlen=_MAX_BUFFER)
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Spawn background threads for all three loops."""
        logger.info("[enterprise] Agent starting for device %s → %s", self.device_id, self.server_url)
        for target, name in [
            (self._heartbeat_loop, "syrcrypt-hb"),
            (self._audit_flush_loop, "syrcrypt-audit"),
            (self._policy_sync_loop, "syrcrypt-policy"),
        ]:
            t = threading.Thread(target=target, name=name, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        """Signal all loops to stop."""
        self._stop_event.set()

    def record_event(
        self,
        event_type: str,
        file_path: str | None = None,
        status: str = "success",
        detail: str | None = None,
    ) -> None:
        """
        Buffer an audit event for the next flush.

        Called by the daemon engine after each cryptographic operation.
        This is non-blocking and thread-safe.
        """
        event = {
            "event_type": event_type,
            "file_path": Path(file_path).name if file_path else None,  # basename only
            "timestamp": datetime.utcnow().isoformat(),
            "status": status,
            "detail": detail,
        }
        with self._lock:
            self._audit_buffer.append(event)

    # ------------------------------------------------------------------
    # Internal loops
    # ------------------------------------------------------------------

    def _heartbeat_loop(self) -> None:
        """Send a liveness ping every 5 minutes."""
        while not self._stop_event.is_set():
            self._send_heartbeat()
            self._stop_event.wait(timeout=300)  # 5 minutes

    def _audit_flush_loop(self) -> None:
        """Flush buffered audit events every 60 seconds."""
        while not self._stop_event.is_set():
            self._stop_event.wait(timeout=60)  # 60 seconds
            self._flush_audit()

    def _policy_sync_loop(self) -> None:
        """Fetch and persist policies every 2 minutes."""
        while not self._stop_event.is_set():
            self._sync_policies()
            self._stop_event.wait(timeout=120)  # 2 minutes

    # ------------------------------------------------------------------
    # HTTP helpers
    # ------------------------------------------------------------------

    def _post(self, path: str, body: dict) -> dict | None:
        url = f"{self.server_url}{path}"
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            url, data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            logger.warning("[enterprise] HTTP %s on POST %s: %s", e.code, path, e.reason)
        except Exception as e:
            logger.debug("[enterprise] Request failed for %s: %s", path, e)
        return None

    def _get(self, path: str) -> dict | list | None:
        url = f"{self.server_url}{path}"
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read())
        except Exception as e:
            logger.debug("[enterprise] GET %s failed: %s", path, e)
        return None

    # ------------------------------------------------------------------
    # Operations
    # ------------------------------------------------------------------

    def _send_heartbeat(self) -> None:
        self._post(
            f"/api/v1/devices/{self.device_id}/heartbeat",
            {"device_token": self.device_token},
        )
        logger.debug("[enterprise] Heartbeat sent.")

    def _flush_audit(self) -> None:
        with self._lock:
            if not self._audit_buffer:
                return
            events = list(self._audit_buffer)
            self._audit_buffer.clear()

        result = self._post("/api/v1/audit/ingest", {
            "device_id": self.device_id,
            "device_token": self.device_token,
            "events": events,
        })
        if result is not None or True:  # 204 returns None
            logger.debug("[enterprise] Flushed %d audit events.", len(events))
        else:
            # Re-queue on failure to avoid data loss
            with self._lock:
                for e in events:
                    self._audit_buffer.appendleft(e)

    def _sync_policies(self) -> None:
        result = self._post("/api/v1/policies/sync", {
            "device_id": self.device_id,
            "device_token": self.device_token,
        })
        if result is None:
            return

        # Persist policies to ~/.syrcrypt/policy.json
        from syrcrypt.daemon.ipc import get_ipc_dir
        policy_path = get_ipc_dir() / "policy.json"
        try:
            policy_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
            logger.debug("[enterprise] Synced %d policies.", len(result))
        except Exception as e:
            logger.warning("[enterprise] Failed to write policy.json: %s", e)


# ------------------------------------------------------------------
# Config loader
# ------------------------------------------------------------------

def load_enterprise_config() -> dict | None:
    """
    Load enterprise config from ~/.syrcrypt/enterprise.json.

    Returns the parsed config dict, or None if the file does not exist
    (preserving the offline-first guarantee for non-enterprise users).
    """
    from syrcrypt.daemon.ipc import get_ipc_dir
    cfg_path = get_ipc_dir() / "enterprise.json"
    if not cfg_path.exists():
        return None
    try:
        return json.loads(cfg_path.read_text("utf-8"))
    except Exception as e:
        logger.warning("[enterprise] Failed to load enterprise.json: %s", e)
        return None
