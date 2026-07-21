import pytest
from broadencrypt.daemon.engine import _zero_bytes

def test_zero_bytes_clears_memory():
    # Long bytes object (length >= 8) should be cleared
    secret = bytearray(b"supersecretkey123")
    secret_bytes = bytes(secret)
    
    assert secret_bytes == b"supersecretkey123"
    _zero_bytes(secret_bytes)
    assert secret_bytes == b"\x00" * 17

def test_zero_bytes_ignores_short_bytes():
    # Short bytes (length < 8) should NOT be cleared to prevent CPython cache issues
    short = b"short"
    assert short == b"short"
    _zero_bytes(short)
    assert short == b"short"

def test_zero_bytes_ignores_invalid_types():
    # Non-bytes objects should not crash
    _zero_bytes(None)
    _zero_bytes([1, 2, 3])
