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
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from broadencrypt.exceptions import PQCDecryptionError, PQCEncryptionError

logger = logging.getLogger(__name__)

#: AES-GCM nonce length in bytes.
NONCE_SIZE: int = 12

#: AES-256-GCM key length in bytes.
AES_KEY_SIZE: int = 32


def aes_gcm_encrypt(
    key: bytes,
    plaintext: bytes,
    nonce: bytes | None = None,
    associated_data: bytes | None = None,
) -> tuple[bytes, bytes]:
    """
    Encrypt *plaintext* with AES-256-GCM.

    Parameters
    ----------
    key:
        32-byte symmetric key (e.g. the shared secret from ML-KEM-768).
    plaintext:
        Arbitrary byte payload to encrypt.
    nonce:
        Optional 12-byte custom nonce. If None, a random nonce is generated.
    associated_data:
        Optional additional authenticated data (AAD).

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
    if nonce is not None and len(nonce) != NONCE_SIZE:
        raise PQCEncryptionError(
            f"Nonce must be {NONCE_SIZE} bytes, got {len(nonce)} bytes."
        )
    try:
        if nonce is None:
            nonce = os.urandom(NONCE_SIZE)
        aes = AESGCM(key)
        ciphertext: bytes = aes.encrypt(nonce, plaintext, associated_data)
        logger.debug(
            "AES-GCM encrypted %d B → %d B ciphertext", len(plaintext), len(ciphertext)
        )
        return nonce, ciphertext
    except Exception as exc:
        raise PQCEncryptionError(f"AES-GCM encryption failed: {exc}") from exc


def aes_gcm_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    associated_data: bytes | None = None,
) -> bytes:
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
    associated_data:
        Optional additional authenticated data (AAD).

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
        plaintext: bytes = aes.decrypt(nonce, ciphertext, associated_data)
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


def hkdf_derive(
    ikm: bytes,
    salt: bytes | None,
    info: bytes,
    length: int = 32,
) -> bytes:
    """
    Derive a key using HKDF-SHA256.

    Parameters
    ----------
    ikm:
        Input keying material (e.g. KEM shared secret).
    salt:
        Salt (usually the Base Nonce). If None, defaults to a string of zeros.
    info:
        Context/application-specific information.
    length:
        Length of the output keying material in bytes. Default is 32 (for AES-256 KEK/DEK).

    Returns
    -------
    bytes
        Derived key.
    """
    try:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=length,
            salt=salt,
            info=info,
        )
        return hkdf.derive(ikm)
    except Exception as exc:
        raise PQCEncryptionError(f"HKDF key derivation failed: {exc}") from exc
