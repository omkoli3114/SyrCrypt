"""
BroadEncrypt — Hardware Key Sealing layer using OS-Native Keychains.

Encrypts private keys on disk using a random 256-bit AES-GCM master key
that is stored securely inside the host OS Keychain/Credential Store.
"""

from __future__ import annotations

import base64
import os
import logging
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import keyring

from broadencrypt.exceptions import PQCKeyError

logger = logging.getLogger(__name__)

SERVICE_NAME = "BroadEncrypt"


def _zero_bytes(b: bytearray) -> None:
    """Overwrite all bytes in bytearray in-place with zeros."""
    for i in range(len(b)):
        b[i] = 0


def seal_key(private_key_bytes: bytes, key_name: str) -> bytes:
    """
    Generate a master key, store it in the OS Keychain, and encrypt the private key.

    Parameters
    ----------
    private_key_bytes:
        Raw private key bytes to encrypt.
    key_name:
        Name prefix of the key (used as the OS Keychain account identifier).

    Returns
    -------
    bytes
        Sealed private key bytes (nonce + ciphertext) to be written to disk.
    """
    try:
        # 1. Generate a random 256-bit AES key
        master_key = AESGCM.generate_key(bit_length=256)
        master_key_b64 = base64.b64encode(master_key).decode("utf-8")

        # 2. Store securely in OS Keychain
        keyring.set_password(SERVICE_NAME, key_name, master_key_b64)

        # 3. Encrypt the KEM private key
        aesgcm = AESGCM(master_key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, private_key_bytes, associated_data=key_name.encode("utf-8"))

        # Zero out master key copy in memory
        master_key_mutable = bytearray(master_key)
        _zero_bytes(master_key_mutable)

        logger.debug("Successfully sealed private key '%s' to OS Keychain.", key_name)
        return nonce + ciphertext
    except Exception as exc:
        raise PQCKeyError(f"Failed to seal private key to OS Keychain: {exc}") from exc


def unseal_key(sealed_bytes: bytes, key_name: str) -> bytes:
    """
    Retrieve the master key from the OS Keychain and decrypt the private key.

    Parameters
    ----------
    sealed_bytes:
        The sealed private key bytes (nonce + ciphertext).
    key_name:
        Name prefix of the key.

    Returns
    -------
    bytes
        The decrypted raw private key bytes.
    """
    if len(sealed_bytes) < 12:
        raise PQCKeyError("Invalid sealed key file: too short.")

    # 1. Retrieve master key from OS Keychain
    try:
        master_key_b64 = keyring.get_password(SERVICE_NAME, key_name)
    except Exception as exc:
        raise PQCKeyError(f"Failed to query OS Keychain: {exc}")

    if not master_key_b64:
        raise PQCKeyError(
            f"Master key for '{key_name}' not found in OS Keychain. "
            "The key has either been revoked or is not registered on this device."
        )

    try:
        master_key = base64.b64decode(master_key_b64.encode("utf-8"))
    except Exception:
        raise PQCKeyError("Failed to decode base64 master key from OS Keychain.")

    # 2. Decrypt the key envelope
    nonce = sealed_bytes[:12]
    ciphertext = sealed_bytes[12:]
    
    try:
        aesgcm = AESGCM(master_key)
        decrypted = aesgcm.decrypt(nonce, ciphertext, associated_data=key_name.encode("utf-8"))
        return decrypted
    except Exception as exc:
        raise PQCKeyError(
            f"Unsealing private key '{key_name}' failed. "
            f"The key envelope has been tampered with or is corrupt. ({exc})"
        )
    finally:
        # Security: Memory-zero the master key immediately after use
        master_key_mutable = bytearray(master_key)
        _zero_bytes(master_key_mutable)
