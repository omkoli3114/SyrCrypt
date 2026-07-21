"""
End-to-end integration tests for broadencrypt.client.Client.

These tests exercise the full workflow:
  generate_keys → encrypt_file → decrypt_file → verify plaintext recovered

They require liboqs to be installed and are therefore marked as integration
tests. They run as part of the default pytest suite.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from broadencrypt import Client, PQCDecryptionError, PQCFormatError, PQCKeyError
from broadencrypt.exceptions import PQCError


@pytest.fixture()
def client() -> Client:
    return Client()


@pytest.fixture()
def tmp_keys(tmp_path: Path, client: Client) -> tuple[Path, Path]:
    """Generate a fresh keypair in a temp directory."""
    pub, priv = client.generate_keys(output_dir=tmp_path / "keys", name="test")
    return pub, priv


@pytest.fixture()
def sample_plaintext(tmp_path: Path) -> Path:
    p = tmp_path / "input.txt"
    p.write_bytes(b"Hello, Post-Quantum World! " * 100)
    return p


class TestGenerateKeys:
    def test_creates_two_files(self, tmp_path: Path, client: Client):
        pub, priv = client.generate_keys(tmp_path)
        assert pub.exists()
        assert priv.exists()

    def test_default_name(self, tmp_path: Path, client: Client):
        pub, priv = client.generate_keys(tmp_path)
        assert pub.name == "key_public.key"
        assert priv.name == "key_private.key"

    def test_custom_name(self, tmp_path: Path, client: Client):
        pub, priv = client.generate_keys(tmp_path, name="alice")
        assert pub.name == "alice_public.key"
        assert priv.name == "alice_private.key"

    def test_key_sizes(self, tmp_path: Path, client: Client):
        from broadencrypt.crypto.kem import PRIVATE_KEY_SIZE, PUBLIC_KEY_SIZE

        pub, priv = client.generate_keys(tmp_path)
        assert pub.stat().st_size == PUBLIC_KEY_SIZE
        assert priv.stat().st_size == PRIVATE_KEY_SIZE

    def test_creates_output_dir(self, tmp_path: Path, client: Client):
        nested = tmp_path / "a" / "b" / "c"
        assert not nested.exists()
        client.generate_keys(nested)
        assert nested.exists()


class TestEncryptFile:
    def test_creates_output_file(
        self, tmp_path: Path, client: Client, tmp_keys, sample_plaintext: Path
    ):
        pub, _ = tmp_keys
        out = tmp_path / "out.pqc"
        client.encrypt_file(sample_plaintext, out, pub)
        assert out.exists()

    def test_output_starts_with_pqc_magic(
        self, tmp_path: Path, client: Client, tmp_keys, sample_plaintext: Path
    ):
        pub, _ = tmp_keys
        out = tmp_path / "out.pqc"
        client.encrypt_file(sample_plaintext, out, pub)
        assert out.read_bytes()[:4] == b"PQC\x01"

    def test_missing_input_raises(
        self, tmp_path: Path, client: Client, tmp_keys
    ):
        pub, _ = tmp_keys
        with pytest.raises(FileNotFoundError):
            client.encrypt_file(
                tmp_path / "nonexistent.txt",
                tmp_path / "out.pqc",
                pub,
            )

    def test_missing_public_key_raises(
        self, tmp_path: Path, client: Client, sample_plaintext: Path
    ):
        with pytest.raises(PQCKeyError):
            client.encrypt_file(
                sample_plaintext,
                tmp_path / "out.pqc",
                tmp_path / "no_such.key",
            )


class TestDecryptFile:
    def test_round_trip_text_file(
        self,
        tmp_path: Path,
        client: Client,
        tmp_keys,
        sample_plaintext: Path,
    ):
        pub, priv = tmp_keys
        encrypted = tmp_path / "out.pqc"
        decrypted = tmp_path / "recovered.txt"

        client.encrypt_file(sample_plaintext, encrypted, pub)
        client.decrypt_file(encrypted, decrypted, priv)

        assert decrypted.read_bytes() == sample_plaintext.read_bytes()

    def test_round_trip_binary_file(
        self, tmp_path: Path, client: Client, tmp_keys
    ):
        pub, priv = tmp_keys
        original = tmp_path / "data.bin"
        original.write_bytes(os.urandom(1024 * 512))  # 512 KB random binary

        encrypted = tmp_path / "data.pqc"
        decrypted = tmp_path / "data_recovered.bin"

        client.encrypt_file(original, encrypted, pub)
        client.decrypt_file(encrypted, decrypted, priv)

        assert decrypted.read_bytes() == original.read_bytes()

    def test_wrong_private_key_raises(
        self,
        tmp_path: Path,
        client: Client,
        tmp_keys,
        sample_plaintext: Path,
    ):
        pub, _ = tmp_keys
        # Generate a second, unrelated keypair
        _, wrong_priv = client.generate_keys(tmp_path / "other_keys", name="other")

        encrypted = tmp_path / "out.pqc"
        client.encrypt_file(sample_plaintext, encrypted, pub)

        with pytest.raises((PQCDecryptionError, PQCError)):
            client.decrypt_file(encrypted, tmp_path / "recovered.txt", wrong_priv)

    def test_corrupted_pqc_raises(
        self, tmp_path: Path, client: Client, tmp_keys, sample_plaintext: Path
    ):
        pub, priv = tmp_keys
        encrypted = tmp_path / "out.pqc"
        client.encrypt_file(sample_plaintext, encrypted, pub)

        # Corrupt the file (flip bytes in the payload section)
        data = bytearray(encrypted.read_bytes())
        data[-1] ^= 0xFF
        encrypted.write_bytes(bytes(data))

        with pytest.raises((PQCDecryptionError, PQCFormatError, PQCError)):
            client.decrypt_file(encrypted, tmp_path / "recovered.txt", priv)

    def test_not_a_pqc_file_raises(
        self, tmp_path: Path, client: Client, tmp_keys
    ):
        _, priv = tmp_keys
        fake = tmp_path / "fake.pqc"
        fake.write_bytes(b"this is not a pqc file at all")

        with pytest.raises((PQCFormatError, PQCError)):
            client.decrypt_file(fake, tmp_path / "recovered.txt", priv)

    def test_missing_encrypted_file_raises(
        self, tmp_path: Path, client: Client, tmp_keys
    ):
        _, priv = tmp_keys
        with pytest.raises(FileNotFoundError):
            client.decrypt_file(
                tmp_path / "nonexistent.pqc",
                tmp_path / "out.txt",
                priv,
            )
