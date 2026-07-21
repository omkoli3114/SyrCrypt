"""
BroadEncrypt — ML-DSA-65 post-quantum digital signature operations.

This module wraps ``oqs.Signature`` and exposes functions to:
- Generate ML-DSA-65 signature keypairs
- Sign messages/payloads
- Verify signatures
"""

from __future__ import annotations

import logging
from typing import Tuple

import oqs

from broadencrypt.exceptions import PQCKeyError, PQCDecryptionError

logger = logging.getLogger(__name__)

#: The signature algorithm used for PKI.
SIG_ALGORITHM: str = "ML-DSA-65"

#: Expected public key size in bytes.
PUBLIC_KEY_SIZE: int = 1952

#: Expected secret key size in bytes.
SECRET_KEY_SIZE: int = 4032


def generate_sig_keypair() -> Tuple[bytes, bytes]:
    """
    Generate a new ML-DSA-65 signature keypair.

    Returns
    -------
    tuple[bytes, bytes]
        ``(public_key, secret_key)`` both as raw bytes.
    """
    try:
        with oqs.Signature(SIG_ALGORITHM) as sig:
            public_key: bytes = sig.generate_keypair()
            secret_key: bytes = sig.export_secret_key()
        logger.debug(
            "Generated %s keypair (pk=%d B, sk=%d B)",
            SIG_ALGORITHM,
            len(public_key),
            len(secret_key),
        )
        return public_key, secret_key
    except Exception as exc:
        raise PQCKeyError(f"Signature keypair generation failed: {exc}") from exc


def sign(message: bytes, secret_key: bytes) -> bytes:
    """
    Sign a message using an ML-DSA-65 secret key.

    Parameters
    ----------
    message:
        Raw bytes to be signed.
    secret_key:
        Raw ML-DSA-65 secret key bytes.

    Returns
    -------
    bytes
        Raw signature bytes.
    """
    if len(secret_key) != SECRET_KEY_SIZE:
        raise PQCKeyError(
            f"Invalid secret key size: expected {SECRET_KEY_SIZE} B, "
            f"got {len(secret_key)} B."
        )
    try:
        with oqs.Signature(SIG_ALGORITHM, secret_key=secret_key) as sig:
            return sig.sign(message)
    except Exception as exc:
        raise PQCKeyError(f"Signing operation failed: {exc}") from exc


def verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
    """
    Verify an ML-DSA-65 signature against a message and public key.

    Parameters
    ----------
    message:
        Raw bytes that were signed.
    signature:
        Raw signature bytes.
    public_key:
        Raw ML-DSA-65 public key bytes.

    Returns
    -------
    bool
        True if the signature is valid, False otherwise.
    """
    if len(public_key) != PUBLIC_KEY_SIZE:
        logger.debug("Verification failed due to invalid public key size.")
        return False
    try:
        with oqs.Signature(SIG_ALGORITHM) as sig:
            return sig.verify(message, signature, public_key)
    except Exception as exc:
        logger.debug("Signature verification raised an exception: %s", exc)
        return False
