"""
Tests for the three security vulnerability fixes:
1. Constant-time token comparison (timing attack prevention)
2. Reliable memory zeroing via bytearray
3. Windows IPC ACL protection (tested structurally)
"""
from __future__ import annotations

import hmac
import os
import time


# ──────────────────────────────────────────────────────────────
# Fix #1: Constant-time token comparison
# ──────────────────────────────────────────────────────────────

def test_compare_digest_accepts_valid_token():
    """compare_digest returns True for identical tokens."""
    token = "abc123def456"
    assert hmac.compare_digest(token.encode(), token.encode())


def test_compare_digest_rejects_invalid_token():
    """compare_digest returns False for mismatched tokens."""
    good = "correcttoken"
    bad  = "wronggtoken!"
    assert not hmac.compare_digest(good.encode(), bad.encode())


def test_ipc_accept_client_uses_compare_digest(tmp_path, monkeypatch):
    """
    Verify that accept_client in ipc.py uses hmac.compare_digest
    and not plain == for token comparison.
    """
    import inspect
    from broadencrypt.daemon import ipc
    src = inspect.getsource(ipc.accept_client)
    assert "compare_digest" in src, (
        "accept_client must use hmac.compare_digest for constant-time token comparison"
    )
    assert "token == expected_token" not in src, (
        "accept_client must NOT use plain == for token comparison"
    )


# ──────────────────────────────────────────────────────────────
# Fix #2: Reliable memory zeroing
# ──────────────────────────────────────────────────────────────

def test_zero_bytes_zeroes_bytearray():
    """_zero_bytes correctly zeros a bytearray in-place."""
    from broadencrypt.daemon.engine import _zero_bytes
    data = bytearray(b"\xff" * 32)
    _zero_bytes(data)
    assert all(b == 0 for b in data), "bytearray should be all zeros after _zero_bytes"


def test_zero_bytes_handles_bytes_without_crash():
    """_zero_bytes does not crash when given a bytes object."""
    from broadencrypt.daemon.engine import _zero_bytes
    data = b"\xff" * 32
    _zero_bytes(data)   # should not raise


def test_zero_bytes_handles_empty():
    """_zero_bytes handles empty input gracefully."""
    from broadencrypt.daemon.engine import _zero_bytes
    _zero_bytes(b"")
    _zero_bytes(bytearray())


def test_zero_bytes_no_ctypes(monkeypatch):
    """_zero_bytes implementation must NOT call ctypes.memset."""
    import inspect
    from broadencrypt.daemon import engine
    src = inspect.getsource(engine._zero_bytes)
    # Filter out docstring lines — ctypes is allowed to be mentioned in comments/docs
    code_lines = [
        line for line in src.splitlines()
        if not line.strip().startswith(("#", '"""', "'''"))
        and '"""' not in line and "'''" not in line
    ]
    code_only = "\n".join(code_lines)
    assert "ctypes.memset" not in code_only, (
        "_zero_bytes must not call ctypes.memset (unreliable on CPython)"
    )


def test_engine_no_ctypes_import():
    """engine.py must not import ctypes at the module level."""
    import inspect
    import broadencrypt.daemon.engine as eng_mod
    src = inspect.getsource(eng_mod)
    # Allow ctypes inside function bodies if ever needed, but not at module level
    lines = src.splitlines()
    top_level_imports = [l.strip() for l in lines if l.startswith("import ") or l.startswith("from ")]
    assert not any("ctypes" in l for l in top_level_imports), (
        "engine.py must not have a top-level ctypes import"
    )


# ──────────────────────────────────────────────────────────────
# Fix #3: Windows token file ACL (structural verification)
# ──────────────────────────────────────────────────────────────

def test_ipc_win32_acl_code_present():
    """
    Verify that the ipc.py token-writing code includes Windows ACL protection.
    """
    import inspect
    from broadencrypt.daemon import ipc
    src = inspect.getsource(ipc.get_token)
    assert "icacls" in src, (
        "get_token must call icacls to restrict token file access on Windows"
    )
    assert "win32" in src, (
        "get_token must have a win32 branch for ACL protection"
    )


def test_token_file_created_on_posix(tmp_path, monkeypatch):
    """On POSIX, token file should be created with restrictive permissions."""
    if os.name != "posix":
        import pytest
        pytest.skip("POSIX-only test")

    import broadencrypt.daemon.ipc as ipc_mod
    monkeypatch.setattr(ipc_mod, "get_ipc_dir", lambda: tmp_path)

    token = ipc_mod.get_token()
    token_file = tmp_path / "token"
    assert token_file.exists()
    mode = oct(token_file.stat().st_mode)
    assert mode.endswith("600"), f"Token file should be 0o600, got {mode}"
    assert len(token) == 64  # secrets.token_hex(32) = 64 hex chars


# ──────────────────────────────────────────────────────────────
# Regression: existing crypto is still correct after changes
# ──────────────────────────────────────────────────────────────

def test_encrypt_decrypt_roundtrip_still_works(tmp_path):
    """Full encrypt → decrypt round-trip still works after security fixes."""
    from broadencrypt.crypto.kem import generate_keypair, encapsulate, decapsulate
    from broadencrypt.crypto.symmetric import aes_gcm_encrypt, aes_gcm_decrypt

    public_key, private_key = generate_keypair()
    kem_ct, shared_secret = encapsulate(public_key)
    recovered_secret = decapsulate(kem_ct, private_key)

    assert shared_secret == recovered_secret

    plaintext = b"Sensitive data that must stay secret."
    nonce, ciphertext = aes_gcm_encrypt(shared_secret, plaintext)
    recovered = aes_gcm_decrypt(shared_secret, nonce, ciphertext)

    assert recovered == plaintext
