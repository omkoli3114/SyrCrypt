"""
Unit tests for Version 2 chunked file streaming.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from broadencrypt import Client, PQCDecryptionError, PQCFormatError
from broadencrypt.exceptions import PQCError


@pytest.fixture()
def client_stream() -> Client:
    # Set a tiny stream_threshold (50 bytes) so files > 50 bytes trigger streaming
    return Client(stream_threshold=50)


@pytest.fixture()
def tmp_keys(tmp_path: Path, client_stream: Client) -> tuple[Path, Path]:
    pub, priv = client_stream.generate_keys(output_dir=tmp_path / "keys", name="stream_test")
    return pub, priv


def test_streaming_round_trip_small(tmp_path: Path, client_stream: Client, tmp_keys: tuple[Path, Path]):
    """Test that a small file exceeding the tiny threshold is streamed and successfully round-tripped."""
    pub_key, priv_key = tmp_keys
    
    plaintext = b"This is a test message that exceeds 50 bytes in length to trigger stream encryption."
    assert len(plaintext) > 50
    
    in_file = tmp_path / "input.txt"
    in_file.write_bytes(plaintext)
    
    enc_file = tmp_path / "output.pqc"
    client_stream.encrypt_file(in_file, enc_file, pub_key)
    
    # Verify it is Version 3
    header_data = enc_file.read_bytes()
    assert header_data[4] == 3  # Version byte is 3
    
    dec_file = tmp_path / "recovered.txt"
    client_stream.decrypt_file(enc_file, dec_file, priv_key)
    
    assert dec_file.read_bytes() == plaintext


def test_streaming_empty_file(tmp_path: Path, client_stream: Client, tmp_keys: tuple[Path, Path]):
    """Test streaming round-trip on an empty (0 bytes) file."""
    pub_key, priv_key = tmp_keys
    
    in_file = tmp_path / "empty.txt"
    in_file.write_bytes(b"")
    
    enc_file = tmp_path / "empty.pqc"
    client_stream.encrypt_file(in_file, enc_file, pub_key)
    
    dec_file = tmp_path / "recovered_empty.txt"
    client_stream.decrypt_file(enc_file, dec_file, priv_key)
    
    assert dec_file.read_bytes() == b""


def test_streaming_corrupted_chunk(tmp_path: Path, client_stream: Client, tmp_keys: tuple[Path, Path]):
    """Test that tampering with any encrypted chunk causes decryption to fail."""
    pub_key, priv_key = tmp_keys
    
    plaintext = b"Corrupted chunk test payload. Make sure it spans multiple chunks. " * 5
    in_file = tmp_path / "input.txt"
    in_file.write_bytes(plaintext)
    
    enc_file = tmp_path / "output.pqc"
    client_stream.encrypt_file(in_file, enc_file, pub_key)
    
    # Tamper with a byte near the end of the encrypted file (inside the payload chunk)
    enc_data = bytearray(enc_file.read_bytes())
    enc_data[-10] ^= 0xFF  # flip bits
    
    tampered_file = tmp_path / "tampered.pqc"
    tampered_file.write_bytes(enc_data)
    
    dec_file = tmp_path / "recovered.txt"
    with pytest.raises(PQCDecryptionError):
        client_stream.decrypt_file(tampered_file, dec_file, priv_key)


def test_streaming_truncated_file(tmp_path: Path, client_stream: Client, tmp_keys: tuple[Path, Path]):
    """Test that truncating/deleting the end of a streamed file is detected."""
    pub_key, priv_key = tmp_keys
    
    plaintext = b"Truncation test payload. Ensure we have at least one large chunk. " * 10
    in_file = tmp_path / "input.txt"
    in_file.write_bytes(plaintext)
    
    enc_file = tmp_path / "output.pqc"
    client_stream.encrypt_file(in_file, enc_file, pub_key)
    
    # Truncate the file by removing the last 20 bytes
    enc_data = enc_file.read_bytes()
    truncated_data = enc_data[:-20]
    
    truncated_file = tmp_path / "truncated.pqc"
    truncated_file.write_bytes(truncated_data)
    
    dec_file = tmp_path / "recovered.txt"
    with pytest.raises(PQCDecryptionError):
        client_stream.decrypt_file(truncated_file, dec_file, priv_key)
