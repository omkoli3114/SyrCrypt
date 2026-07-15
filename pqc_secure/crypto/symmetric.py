"""
PQC Secure — AES-256-GCM symmetric encryption helpers.

Provides two pure functions:

- :func:`aes_gcm_encrypt` — encrypt plaintext, returning ``(nonce, ciphertext)``
- :func:`aes_gcm_decrypt` — decrypt ciphertext using stored nonce

The key is expected to be exactly 32 bytes (256 bits), matching the shared
secret produced by ML-KEM-768 encapsulation / decapsulation.
"""

from __future__ import annotations

import logging
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pqc_secure.exceptions import PQCDecryptionError, PQCEncryptionError

logger = logging.getLogger(__name__)

#: AES-GCM nonce length in bytes.
NONCE_SIZE: int = 12

#: AES-256-GCM key length in bytes.
AES_KEY_SIZE: int = 32


def aes_gcm_encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt *plaintext* with AES-256-GCM using a fresh random nonce.

    Parameters
    ----------
    key:
        32-byte symmetric key (e.g. the shared secret from ML-KEM-768).
    plaintext:
        Arbitrary byte payload to encrypt.

    Returns
    -------
    tuple[bytes, bytes]
        ``(nonce, ciphertext)`` where *ciphertext* includes the 16-byte
        AES-GCM authentication tag appended by the ``cryptography`` library.

    Raises
    ------
    PQCEncryptionError
        If *key* is not 32 bytes or if the AESGCM call fails.
    """
    if len(key) != AES_KEY_SIZE:
        raise PQCEncryptionError(
            f"AES key must be {AES_KEY_SIZE} bytes, got {len(key)} bytes."
        )
    try:
        nonce: bytes = os.urandom(NONCE_SIZE)
        aes = AESGCM(key)
        ciphertext: bytes = aes.encrypt(nonce, plaintext, None)
        logger.debug(
            "AES-GCM encrypted %d B → %d B ciphertext", len(plaintext), len(ciphertext)
        )
        return nonce, ciphertext
    except Exception as exc:
        raise PQCEncryptionError(f"AES-GCM encryption failed: {exc}") from exc


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """
    Decrypt *ciphertext* with AES-256-GCM.

    Parameters
    ----------
    key:
        32-byte symmetric key — must match the key used during encryption.
    nonce:
        12-byte nonce stored in the ``.pqc`` file.
    ciphertext:
        AES-GCM ciphertext (including the 16-byte authentication tag).

    Returns
    -------
    bytes
        Recovered plaintext.

    Raises
    ------
    PQCDecryptionError
        If the authentication tag verification fails (wrong key, tampered data,
        or incorrect nonce).
    PQCEncryptionError
        If *key* is not 32 bytes.
    """
    if len(key) != AES_KEY_SIZE:
        raise PQCEncryptionError(
            f"AES key must be {AES_KEY_SIZE} bytes, got {len(key)} bytes."
        )
    try:
        aes = AESGCM(key)
        plaintext: bytes = aes.decrypt(nonce, ciphertext, None)
        logger.debug(
            "AES-GCM decrypted %d B ciphertext → %d B plaintext",
            len(ciphertext),
            len(plaintext),
        )
        return plaintext
    except InvalidTag as exc:
        raise PQCDecryptionError(
            "AES-GCM authentication failed — wrong key or tampered ciphertext."
        ) from exc
    except Exception as exc:
        raise PQCDecryptionError(f"AES-GCM decryption failed: {exc}") from exc
