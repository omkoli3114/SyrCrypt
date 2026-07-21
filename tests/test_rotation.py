"""
Unit and integration tests for Version 3 envelope encryption and Key Rotation.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from broadencrypt import Client, PQCDecryptionError, PQCFormatError


@pytest.fixture()
def client() -> Client:
    return Client(stream_threshold=100)  # Low stream threshold to test streaming rotation easily


@pytest.fixture()
def keypairs(tmp_path: Path, client: Client) -> dict[str, tuple[Path, Path]]:
    pub_a, priv_a = client.generate_keys(output_dir=tmp_path / "keys", name="alice")
    pub_b, priv_b = client.generate_keys(output_dir=tmp_path / "keys", name="bob")
    return {
        "alice": (pub_a, priv_a),
        "bob": (pub_b, priv_b),
    }


def test_v3_round_trip_single_block(tmp_path: Path, client: Client, keypairs: dict[str, tuple[Path, Path]]):
    """Test Version 3 single-block encryption and decryption."""
    pub_a, priv_a = keypairs["alice"]
    
    plaintext = b"This is a Version 3 single-block test payload."
    in_file = tmp_path / "input.txt"
    in_file.write_bytes(plaintext)
    
    enc_file = tmp_path / "output.pqc"
    client.encrypt_file(in_file, enc_file, pub_a)
    
    # Verify version 3 in the header
    data = enc_file.read_bytes()
    assert data[4] == 3
    
    dec_file = tmp_path / "recovered.txt"
    client.decrypt_file(enc_file, dec_file, priv_a)
    assert dec_file.read_bytes() == plaintext


def test_v3_round_trip_streaming(tmp_path: Path, client: Client, keypairs: dict[str, tuple[Path, Path]]):
    """Test Version 3 chunked-streaming encryption and decryption."""
    pub_a, priv_a = keypairs["alice"]
    
    plaintext = b"Streaming Version 3 payload. " * 10  # 290 bytes > 100 bytes threshold
    in_file = tmp_path / "input.txt"
    in_file.write_bytes(plaintext)
    
    enc_file = tmp_path / "output.pqc"
    client.encrypt_file(in_file, enc_file, pub_a)
    
    # Verify version 3 in the header
    data = enc_file.read_bytes()
    assert data[4] == 3
    
    dec_file = tmp_path / "recovered.txt"
    client.decrypt_file(enc_file, dec_file, priv_a)
    assert dec_file.read_bytes() == plaintext


def test_key_rotation_single_block(tmp_path: Path, client: Client, keypairs: dict[str, tuple[Path, Path]]):
    """Test key rotation for a single-block Version 3 file."""
    pub_a, priv_a = keypairs["alice"]
    pub_b, priv_b = keypairs["bob"]
    
    plaintext = b"Symmetric Key Rotation Test Payload for Single Block Mode."
    in_file = tmp_path / "input.txt"
    in_file.write_bytes(plaintext)
    
    enc_file = tmp_path / "output_alice.pqc"
    client.encrypt_file(in_file, enc_file, pub_a)
    
    rotated_file = tmp_path / "output_bob.pqc"
    client.rotate_key(enc_file, rotated_file, priv_a, pub_b)
    
    # Verify Bob can decrypt
    dec_bob = tmp_path / "decrypted_bob.txt"
    client.decrypt_file(rotated_file, dec_bob, priv_b)
    assert dec_bob.read_bytes() == plaintext
    
    # Verify Alice can no longer decrypt the rotated file
    dec_alice = tmp_path / "decrypted_alice.txt"
    with pytest.raises(PQCDecryptionError):
        client.decrypt_file(rotated_file, dec_alice, priv_a)


def test_key_rotation_streaming(tmp_path: Path, client: Client, keypairs: dict[str, tuple[Path, Path]]):
    """Test key rotation for a streaming Version 3 file."""
    pub_a, priv_a = keypairs["alice"]
    pub_b, priv_b = keypairs["bob"]
    
    plaintext = b"Symmetric Key Rotation Test Payload for Streaming Mode. " * 10
    in_file = tmp_path / "input.txt"
    in_file.write_bytes(plaintext)
    
    enc_file = tmp_path / "output_alice.pqc"
    client.encrypt_file(in_file, enc_file, pub_a)
    
    rotated_file = tmp_path / "output_bob.pqc"
    client.rotate_key(enc_file, rotated_file, priv_a, pub_b)
    
    # Verify Bob can decrypt
    dec_bob = tmp_path / "decrypted_bob.txt"
    client.decrypt_file(rotated_file, dec_bob, priv_b)
    assert dec_bob.read_bytes() == plaintext
    
    # Verify Alice can no longer decrypt the rotated file
    dec_alice = tmp_path / "decrypted_alice.txt"
    with pytest.raises(PQCDecryptionError):
        client.decrypt_file(rotated_file, dec_alice, priv_a)


def test_rotation_replaces_only_header_not_payload_data(tmp_path: Path, client: Client, keypairs: dict[str, tuple[Path, Path]]):
    """Verify that rotation preserves payload block byte-for-byte directly from original."""
    pub_a, priv_a = keypairs["alice"]
    pub_b, priv_b = keypairs["bob"]
    
    plaintext = b"Payload verification."
    in_file = tmp_path / "input.txt"
    in_file.write_bytes(plaintext)
    
    enc_file = tmp_path / "output_alice.pqc"
    client.encrypt_file(in_file, enc_file, pub_a)
    
    rotated_file = tmp_path / "output_bob.pqc"
    client.rotate_key(enc_file, rotated_file, priv_a, pub_b)
    
    # Read payload offsets directly
    # Version 3 header size is 1177 bytes.
    # The payload starts at offset 1177.
    data_orig = enc_file.read_bytes()[1177:]
    data_rot = rotated_file.read_bytes()[1177:]
    
    assert data_orig == data_rot  # The ciphertext payload is exactly identical! No re-encryption occurred.


def test_cli_rotation(tmp_path: Path, keypairs: dict[str, tuple[Path, Path]]):
    """Test rotation via CLI execution."""
    import sys
    pub_a, priv_a = keypairs["alice"]
    pub_b, priv_b = keypairs["bob"]
    
    plaintext = b"CLI Rotation test payload."
    in_file = tmp_path / "input.txt"
    in_file.write_bytes(plaintext)
    
    enc_file = tmp_path / "cli_alice.pqc"
    subprocess.run([sys.executable, "-m", "broadencrypt.cli.main", "encrypt", str(in_file), str(enc_file), str(pub_a)], check=True)
    
    rotated_file = tmp_path / "cli_bob.pqc"
    subprocess.run([sys.executable, "-m", "broadencrypt.cli.main", "rotate", str(enc_file), str(rotated_file), str(priv_a), str(pub_b)], check=True)
    
    dec_file = tmp_path / "cli_recovered.txt"
    subprocess.run([sys.executable, "-m", "broadencrypt.cli.main", "decrypt", str(rotated_file), str(dec_file), str(priv_b)], check=True)
    assert dec_file.read_bytes() == plaintext

