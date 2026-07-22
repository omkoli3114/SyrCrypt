import pytest
from broadencrypt.daemon.engine import _zero_bytes

def test_zero_bytes_clears_bytearray():
    """bytearray is zeroed in-place — primary use case for key material."""
    secret = bytearray(b"supersecretkey123")
    assert secret == bytearray(b"supersecretkey123")
    _zero_bytes(secret)
    assert secret == bytearray(17), "bytearray must be all zeros after _zero_bytes"

def test_zero_bytes_does_not_crash_on_bytes():
    """bytes objects are immutable so cannot be zeroed in-place, but must not crash."""
    secret_bytes = b"supersecretkey123"
    _zero_bytes(secret_bytes)  # Should not raise or modify the immutable bytes

def test_zero_bytes_ignores_short_bytes():
    """Short bytes should not crash."""
    short = b"short"
    _zero_bytes(short)
    assert short == b"short"  # Immutable — cannot be changed

def test_zero_bytes_ignores_invalid_types():
    """Non-bytes/bytearray objects should not crash."""
    _zero_bytes(None)
    _zero_bytes([1, 2, 3])
