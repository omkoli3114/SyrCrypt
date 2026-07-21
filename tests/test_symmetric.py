"""
Tests for broadencrypt.crypto.symmetric — AES-256-GCM operations.
"""

import os

import pytest

from broadencrypt.crypto.symmetric import AES_KEY_SIZE, NONCE_SIZE, aes_gcm_decrypt, aes_gcm_encrypt
from broadencrypt.exceptions import PQCDecryptionError, PQCEncryptionError


def _random_key() -> bytes:
    return os.urandom(AES_KEY_SIZE)


class TestAesGcmEncrypt:
    def test_returns_nonce_and_ciphertext(self):
        key = _random_key()
        nonce, ct = aes_gcm_encrypt(key, b"hello world")
        assert isinstance(nonce, bytes)
        assert isinstance(ct, bytes)

    def test_nonce_length(self):
        nonce, _ = aes_gcm_encrypt(_random_key(), b"data")
        assert len(nonce) == NONCE_SIZE

    def test_ciphertext_longer_than_plaintext(self):
        plaintext = b"some data"
        _, ct = aes_gcm_encrypt(_random_key(), plaintext)
        # AES-GCM appends a 16-byte auth tag
        assert len(ct) == len(plaintext) + 16

    def test_nonce_is_random(self):
        key = _random_key()
        nonce1, _ = aes_gcm_encrypt(key, b"data")
        nonce2, _ = aes_gcm_encrypt(key, b"data")
        assert nonce1 != nonce2, "Each encryption must use a fresh nonce"

    def test_invalid_key_length_raises(self):
        with pytest.raises(PQCEncryptionError, match="AES key must be"):
            aes_gcm_encrypt(b"\x00" * 16, b"data")

    def test_empty_key_raises(self):
        with pytest.raises(PQCEncryptionError):
            aes_gcm_encrypt(b"", b"data")

    def test_empty_plaintext(self):
        """Empty plaintext is valid — only the 16-byte tag is produced."""
        nonce, ct = aes_gcm_encrypt(_random_key(), b"")
        assert len(ct) == 16


class TestAesGcmDecrypt:
    def test_round_trip(self):
        key = _random_key()
        plaintext = b"Post-Quantum Secure!"
        nonce, ct = aes_gcm_encrypt(key, plaintext)
        recovered = aes_gcm_decrypt(key, nonce, ct)
        assert recovered == plaintext

    def test_round_trip_large_payload(self):
        key = _random_key()
        plaintext = os.urandom(1024 * 1024)  # 1 MB
        nonce, ct = aes_gcm_encrypt(key, plaintext)
        recovered = aes_gcm_decrypt(key, nonce, ct)
        assert recovered == plaintext

    def test_wrong_key_raises(self):
        key = _random_key()
        nonce, ct = aes_gcm_encrypt(key, b"secret")
        wrong_key = _random_key()
        with pytest.raises(PQCDecryptionError, match="authentication failed"):
            aes_gcm_decrypt(wrong_key, nonce, ct)

    def test_tampered_ciphertext_raises(self):
        key = _random_key()
        nonce, ct = aes_gcm_encrypt(key, b"secret")
        tampered = ct[:-1] + bytes([ct[-1] ^ 0xFF])
        with pytest.raises(PQCDecryptionError):
            aes_gcm_decrypt(key, nonce, tampered)

    def test_wrong_nonce_raises(self):
        key = _random_key()
        nonce, ct = aes_gcm_encrypt(key, b"secret")
        wrong_nonce = os.urandom(NONCE_SIZE)
        with pytest.raises(PQCDecryptionError):
            aes_gcm_decrypt(key, wrong_nonce, ct)

    def test_invalid_key_length_raises(self):
        with pytest.raises(PQCEncryptionError):
            aes_gcm_decrypt(b"\x00" * 8, os.urandom(NONCE_SIZE), b"\x00" * 32)
