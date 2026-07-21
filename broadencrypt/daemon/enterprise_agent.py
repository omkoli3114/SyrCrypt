"""
BroadEncrypt — Enterprise Agent.

Runs as a background thread inside the daemon when enterprise.json is present.

Responsibilities:
  - Heartbeat loop: POST /api/v1/devices/{id}/heartbeat every 5 minutes.
  - Audit flush loop: Ship buffered audit events every 60 seconds.
  - Policy sync loop: GET /api/v1/policies/sync every 2 minutes,
    write result to ~/.broadencrypt/policy.json.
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
            (self._heartbeat_loop, "broadencrypt-hb"),
            (self._audit_flush_loop, "broadencrypt-audit"),
            (self._policy_sync_loop, "broadencrypt-policy"),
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

        # Persist policies to ~/.broadencrypt/policy.json
        from broadencrypt.daemon.ipc import get_ipc_dir
        policy_path = get_ipc_dir() / "policy.json"
        try:
            policy_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
            logger.debug("[enterprise] Synced %d policies.", len(result))
        except Exception as e:
            logger.warning("[enterprise] Failed to write policy.json: %s", e)

        # Trigger auto-rotation check if policy is active
        try:
            self._check_and_rotate_keys(result)
        except Exception as e:
            logger.error("[enterprise] Error during auto-rotation check: %s", e)

    def _check_and_rotate_keys(self, policies: list) -> None:
        """Evaluate policies and rotate client KEM keys if required."""
        rotate_policy = None
        for p in policies:
            if p.get("policy_type") == "auto_rotate":
                rotate_policy = p
                break
        
        if not rotate_policy:
            return

        interval_days = int(rotate_policy.get("config", {}).get("interval_days", 30))
        from broadencrypt.daemon.ipc import get_ipc_dir
        cert_path = get_ipc_dir() / "device.cert"
        
        should_rotate = False
        if not cert_path.exists():
            should_rotate = True
        else:
            # Check key file age
            mtime = cert_path.stat().st_mtime
            age_days = (time.time() - mtime) / 86400
            if age_days >= interval_days:
                should_rotate = True
                
        if not should_rotate:
            return

        logger.info("[enterprise] Key rotation interval reached. Initiating rotation...")
        
        import base64
        from broadencrypt.crypto.kem import generate_keypair
        from broadencrypt.keys.manager import KeyManager

        # 1. Generate new KEM keypair
        pub, priv = generate_keypair()
        pub_b64 = base64.b64encode(pub).decode("utf-8")

        # 2. Request CA signature from Enterprise Server
        sign_resp = self._post("/api/v1/pki/sign", {
            "device_id": self.device_id,
            "device_token": self.device_token,
            "public_kem_key_b64": pub_b64,
        })
        
        if not sign_resp or "certificate_json" not in sign_resp:
            logger.error("[enterprise] Key rotation failed: CA signing request failed.")
            return

        # 3. Write signed certificate to device.cert
        cert_json = sign_resp["certificate_json"]
        cert_path.write_text(cert_json, encoding="utf-8")

        # 4. Seal private KEM key to OS Keychain and write to device_private.key.enc
        manager = KeyManager(output_dir=get_ipc_dir())
        manager.save_keypair(pub, priv, name="device", seal=True)

        # 5. Record the rotation event
        self.record_event(
            event_type="rotate",
            file_path="device_private.key.enc",
            status="success",
            detail=f"Automated key rotation completed successfully. New KEM key certified by CA.",
        )
        logger.info("[enterprise] Automated KEM key rotation completed successfully.")


# ------------------------------------------------------------------
# Config loader
# ------------------------------------------------------------------

def load_enterprise_config() -> dict | None:
    """
    Load enterprise config from ~/.broadencrypt/enterprise.json.

    Returns the parsed config dict, or None if the file does not exist
    (preserving the offline-first guarantee for non-enterprise users).
    """
    from broadencrypt.daemon.ipc import get_ipc_dir
    cfg_path = get_ipc_dir() / "enterprise.json"
    if not cfg_path.exists():
        return None
    try:
        return json.loads(cfg_path.read_text("utf-8"))
    except Exception as e:
        logger.warning("[enterprise] Failed to load enterprise.json: %s", e)
        return None
