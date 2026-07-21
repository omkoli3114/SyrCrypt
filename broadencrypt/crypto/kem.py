"""
PQC Secure — ML-KEM-768 key encapsulation operations.

This module wraps ``oqs.KeyEncapsulation`` and exposes three pure functions:

- :func:`generate_keypair`  — create a new ML-KEM-768 keypair
- :func:`encapsulate`       — encapsulate a shared secret using a public key
- :func:`decapsulate`       — recover the shared secret using a private key

All three functions raise :class:`~broadencrypt.exceptions.PQCKeyError` or
:class:`~broadencrypt.exceptions.PQCDecryptionError` on failure rather than
propagating raw ``oqs`` exceptions.
"""

from __future__ import annotations

import logging
from typing import Tuple

import oqs

from broadencrypt.exceptions import PQCDecryptionError, PQCKeyError

logger = logging.getLogger(__name__)

#: The KEM algorithm used throughout the SDK.
KEM_ALGORITHM: str = "ML-KEM-768"

#: Expected public key length in bytes (ML-KEM-768).
PUBLIC_KEY_SIZE: int = 1184

#: Expected private key (secret key) length in bytes (ML-KEM-768).
PRIVATE_KEY_SIZE: int = 2400

#: Length of the KEM ciphertext produced by :func:`encapsulate` (bytes).
KEM_CIPHERTEXT_SIZE: int = 1088

#: Length of the shared secret produced by KEM operations (bytes).
#: Equals 32 — suitable for AES-256-GCM without a KDF.
SHARED_SECRET_SIZE: int = 32


def generate_keypair() -> Tuple[bytes, bytes]:
    """
    Generate a new ML-KEM-768 keypair.

    Returns
    -------
    tuple[bytes, bytes]
        ``(public_key, private_key)`` both as raw bytes.

    Raises
    ------
    PQCKeyError
        If the underlying liboqs call fails unexpectedly.
    """
    try:
        with oqs.KeyEncapsulation(KEM_ALGORITHM) as kem:
            public_key: bytes = kem.generate_keypair()
            private_key: bytes = kem.export_secret_key()
        logger.debug(
            "Generated %s keypair (pk=%d B, sk=%d B)",
            KEM_ALGORITHM,
            len(public_key),
            len(private_key),
        )
        return public_key, private_key
    except Exception as exc:
        raise PQCKeyError(f"Keypair generation failed: {exc}") from exc


def encapsulate(public_key: bytes) -> Tuple[bytes, bytes]:
    """
    Encapsulate a fresh shared secret using *public_key*.

    Parameters
    ----------
    public_key:
        Raw ML-KEM-768 public key bytes (must be :data:`PUBLIC_KEY_SIZE` bytes).

    Returns
    -------
    tuple[bytes, bytes]
        ``(kem_ciphertext, shared_secret)`` — both as raw bytes.
        The *kem_ciphertext* must be stored alongside the encrypted payload
        so the recipient can recover *shared_secret* during decryption.

    Raises
    ------
    PQCKeyError
        If *public_key* has an unexpected length or the encapsulation fails.
    """
    if len(public_key) != PUBLIC_KEY_SIZE:
        raise PQCKeyError(
            f"Invalid public key size: expected {PUBLIC_KEY_SIZE} B, "
            f"got {len(public_key)} B."
        )
    try:
        with oqs.KeyEncapsulation(KEM_ALGORITHM) as kem:
            kem_ciphertext, shared_secret = kem.encap_secret(public_key)
        logger.debug(
            "Encapsulated shared secret (ct=%d B, ss=%d B)",
            len(kem_ciphertext),
            len(shared_secret),
        )
        return kem_ciphertext, shared_secret
    except Exception as exc:
        raise PQCKeyError(f"Encapsulation failed: {exc}") from exc


def decapsulate(kem_ciphertext: bytes, private_key: bytes) -> bytes:
    """
    Decapsulate the shared secret from *kem_ciphertext* using *private_key*.

    Parameters
    ----------
    kem_ciphertext:
        The KEM ciphertext produced by :func:`encapsulate`.
    private_key:
        Raw ML-KEM-768 private key bytes (must be :data:`PRIVATE_KEY_SIZE` bytes).

    Returns
    -------
    bytes
        The recovered shared secret (:data:`SHARED_SECRET_SIZE` bytes).

    Raises
    ------
    PQCKeyError
        If *private_key* has an unexpected length.
    PQCDecryptionError
        If decapsulation fails (wrong key or tampered ciphertext).
    """
    if len(private_key) != PRIVATE_KEY_SIZE:
        raise PQCKeyError(
            f"Invalid private key size: expected {PRIVATE_KEY_SIZE} B, "
            f"got {len(private_key)} B."
        )
    try:
        with oqs.KeyEncapsulation(KEM_ALGORITHM, private_key) as kem:
            shared_secret: bytes = kem.decap_secret(kem_ciphertext)
        logger.debug("Decapsulated shared secret (%d B)", len(shared_secret))
        return shared_secret
    except Exception as exc:
        raise PQCDecryptionError(f"KEM decapsulation failed: {exc}") from exc
