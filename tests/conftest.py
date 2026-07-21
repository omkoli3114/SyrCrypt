import json
import subprocess
import sys
import time
import pytest
from broadencrypt.daemon.ipc import connect_client

@pytest.fixture(scope="session", autouse=True)
def pqc_daemon():
    """Start the pqcd daemon for the duration of the test session."""
    already_running = False
    try:
        conn = connect_client()
        conn.close()
        already_running = True
    except Exception:
        pass

    if already_running:
        yield
        return

    # Spawn background daemon process
    from broadencrypt.daemon.ipc import get_ipc_dir
    log_path = get_ipc_dir() / "daemon.log"
    log_file = open(log_path, "a", encoding="utf-8")
    if sys.platform == "win32":
        creationflags = 0x00000200 | 0x00000008
        proc = subprocess.Popen(
            [sys.executable, "-u", "-m", "broadencrypt.daemon.daemon"],
            creationflags=creationflags,
            stdout=log_file,
            stderr=log_file,
            close_fds=False
        )
    else:
        proc = subprocess.Popen(
            [sys.executable, "-u", "-m", "broadencrypt.daemon.daemon"],
            start_new_session=True,
            stdout=log_file,
            stderr=log_file,
            close_fds=True
        )

    # Wait for daemon socket to be responsive
    success = False
    for _ in range(15):
        time.sleep(0.2)
        try:
            conn = connect_client()
            conn.close()
            success = True
            break
        except Exception:
            pass

    if not success:
        proc.terminate()
        raise RuntimeError("Failed to start pqcd daemon for pytest suite.")

    yield

    # Stop daemon cleanly
    try:
        conn = connect_client()
        req = {
            "jsonrpc": "2.0",
            "method": "stop_daemon",
            "params": {},
            "id": 1
        }
        conn.sendall((json.dumps(req) + "\n").encode("utf-8"))
        conn.close()
    except Exception:
        pass
    time.sleep(0.5)
