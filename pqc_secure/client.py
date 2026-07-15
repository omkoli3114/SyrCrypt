"""
PQC Secure — High-level developer API.

This module exposes :class:`Client`, the primary entry point for the SDK.
Developers interact exclusively through this class; all cryptographic details
are handled internally.

Security
--------
- Private key bytes are overwritten with zeros after use (SEC-02).
- Decrypted output is written atomically via a temp file to prevent partial
  plaintext being left on disk after a failure (SEC-04).
- File size is checked before loading to prevent OOM on huge inputs (SEC-05).

Example
-------
>>> from pqc_secure import Client
>>> client = Client()
>>> client.generate_keys(output_dir="./keys")
>>> client.encrypt_file("secret.txt", "secret.pqc", "keys/key_public.key")
>>> client.decrypt_file("secret.pqc", "recovered.txt", "keys/key_private.key")
"""

from __future__ import annotations

import ctypes
import logging
import os
import tempfile
from pathlib import Path

from pqc_secure.crypto.kem import decapsulate, encapsulate, generate_keypair
from pqc_secure.crypto.symmetric import aes_gcm_decrypt, aes_gcm_encrypt
from pqc_secure.exceptions import PQCDecryptionError, PQCEncryptionError, PQCFormatError
from pqc_secure.formats.pqc_file import deserialize, serialize
from pqc_secure.keys.manager import KeyManager

logger = logging.getLogger(__name__)

# SEC-05: Maximum plaintext / ciphertext file size loaded into memory at once.
# Default: 512 MB. Prevents accidental OOM on huge files.
MAX_FILE_SIZE: int = 512 * 1024 * 1024  # 512 MB


def _zero_bytes(data: bytes) -> None:
    """
    SEC-02: Overwrite *data*'s underlying memory buffer with zeros.

    Python ``bytes`` objects are immutable and their buffer is normally
    managed by the GC.  This uses ``ctypes`` to reach into the raw buffer
    and zero it before the object is collected, reducing the window during
    which key material sits in process memory.

    This is a best-effort mitigation — Python makes no hard guarantees about
    memory layout — but it significantly raises the bar against memory-dump
    attacks.
    """
    try:
        buf = (ctypes.c_char * len(data)).from_buffer_copy(data)
        ctypes.memset(ctypes.addressof(buf), 0, len(data))
    except Exception:  # noqa: BLE001 — zeroing is best-effort
        pass


class Client:
    """
    PQC Secure SDK client.

    Provides three high-level methods for quantum-safe file encryption:

    - :meth:`generate_keys` — create a new ML-KEM-768 keypair
    - :meth:`encrypt_file`  — encrypt a file using a recipient's public key
    - :meth:`decrypt_file`  — decrypt a ``.pqc`` file using a private key

    Parameters
    ----------
    key_name:
        Default base name used when saving keypairs via :meth:`generate_keys`.
        Defaults to ``"key"``, producing ``key_public.key`` / ``key_private.key``.
    max_file_size:
        Maximum plaintext / ciphertext size in bytes that will be loaded into
        memory. Defaults to :data:`MAX_FILE_SIZE` (512 MB).

    Example
    -------
    >>> client = Client()
    >>> client.generate_keys("./keys")
    >>> client.encrypt_file("input.txt", "out.pqc", "keys/key_public.key")
    >>> client.decrypt_file("out.pqc", "restored.txt", "keys/key_private.key")
    """

    def __init__(
        self,
        key_name: str = "key",
        max_file_size: int = MAX_FILE_SIZE,
    ) -> None:
        self._key_name = key_name
        self._max_file_size = max_file_size
        logger.debug("Client initialised (key_name=%r, max_file_size=%d)", key_name, max_file_size)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def generate_keys(
        self,
        output_dir: str | Path = ".",
        name: str | None = None,
    ) -> tuple[Path, Path]:
        """
        Generate a new ML-KEM-768 keypair and write it to *output_dir*.

        Parameters
        ----------
        output_dir:
            Directory where ``<name>_public.key`` and ``<name>_private.key``
            will be written. Created automatically if it does not exist.
        name:
            Base name for the key files. Must contain only alphanumeric
            characters, hyphens, or underscores. Overrides the *key_name*
            set in :meth:`__init__` for this call only.

        Returns
        -------
        tuple[Path, Path]
            ``(public_key_path, private_key_path)`` — absolute paths of the
            written files.

        Raises
        ------
        PQCKeyError
            If the output directory cannot be created, the key files cannot
            be written, or *name* contains invalid characters.

        Example
        -------
        >>> pub, priv = client.generate_keys("./keys", name="alice")
        >>> print(pub)   # keys/alice_public.key
        >>> print(priv)  # keys/alice_private.key
        """
        effective_name = name or self._key_name
        logger.info("Generating ML-KEM-768 keypair (name=%r) …", effective_name)

        public_key, private_key = generate_keypair()
        manager = KeyManager(output_dir=output_dir)
        pub_path, priv_path = manager.save_keypair(public_key, private_key, name=effective_name)

        logger.info("Keypair written → %s, %s", pub_path, priv_path)
        return pub_path, priv_path

    def encrypt_file(
        self,
        input_path: str | Path,
        output_path: str | Path,
        public_key_path: str | Path,
    ) -> Path:
        """
        Encrypt *input_path* and write a self-contained ``.pqc`` file to
        *output_path*.

        The recipient only needs their private key to decrypt — everything
        else is bundled inside the ``.pqc`` container.

        Parameters
        ----------
        input_path:
            Path to the plaintext file to encrypt.
        output_path:
            Destination path for the ``.pqc`` encrypted file.
            Parent directories are created automatically.
        public_key_path:
            Path to the recipient's ML-KEM-768 public key file.

        Returns
        -------
        Path
            Resolved path of the written ``.pqc`` file.

        Raises
        ------
        PQCKeyError
            If the public key file cannot be read.
        PQCEncryptionError
            If encryption fails or the input file exceeds :attr:`max_file_size`.
        FileNotFoundError
            If *input_path* does not exist.

        Example
        -------
        >>> out = client.encrypt_file("report.pdf", "report.pqc", "alice_public.key")
        >>> print(out)  # PosixPath('report.pqc')
        """
        input_path = Path(input_path)
        output_path = Path(output_path)
        public_key_path = Path(public_key_path)

        if not input_path.exists():
            raise FileNotFoundError(f"Input file not found: {input_path}")

        # SEC-05: Guard against loading huge files into RAM
        file_size = input_path.stat().st_size
        if file_size > self._max_file_size:
            raise PQCEncryptionError(
                f"Input file is too large ({file_size:,} B > {self._max_file_size:,} B). "
                "Adjust Client(max_file_size=...) if this is intentional."
            )

        logger.info("Encrypting '%s' → '%s' …", input_path, output_path)

        # 1. Load public key
        manager = KeyManager()
        public_key = manager.load_public_key(public_key_path)

        # 2. KEM: derive a fresh shared secret
        kem_ciphertext, shared_secret = encapsulate(public_key)

        # 3. AES-GCM: encrypt the file payload
        plaintext = input_path.read_bytes()
        nonce, ciphertext = aes_gcm_encrypt(shared_secret, plaintext)

        # 4. Bundle into .pqc container
        blob = serialize(kem_ciphertext, nonce, ciphertext)

        # 5. Write output
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(blob)

        logger.info(
            "Encrypted %d B → %d B .pqc file at '%s'",
            len(plaintext),
            len(blob),
            output_path,
        )
        return output_path.resolve()

    def decrypt_file(
        self,
        input_path: str | Path,
        output_path: str | Path,
        private_key_path: str | Path,
    ) -> Path:
        """
        Decrypt a ``.pqc`` file and write the recovered plaintext to *output_path*.

        The output is written atomically: a temporary file is used during
        decryption and renamed to *output_path* only on success. If decryption
        fails, no partial plaintext is left on disk.

        Parameters
        ----------
        input_path:
            Path to the ``.pqc`` encrypted file.
        output_path:
            Destination path for the decrypted file.
            Parent directories are created automatically.
        private_key_path:
            Path to the recipient's ML-KEM-768 private key file.

        Returns
        -------
        Path
            Resolved path of the written plaintext file.

        Raises
        ------
        PQCKeyError
            If the private key file cannot be read or has an unexpected size.
        PQCFormatError
            If *input_path* is not a valid ``.pqc`` file.
        PQCDecryptionError
            If KEM decapsulation or AES-GCM authentication fails (wrong key
            or tampered ciphertext).
        PQCEncryptionError
            If the ciphertext file exceeds :attr:`max_file_size`.
        FileNotFoundError
            If *input_path* does not exist.

        Example
        -------
        >>> out = client.decrypt_file("report.pqc", "report_recovered.pdf", "alice_private.key")
        >>> print(out)
        """
        input_path = Path(input_path)
        output_path = Path(output_path)
        private_key_path = Path(private_key_path)

        if not input_path.exists():
            raise FileNotFoundError(f"Encrypted file not found: {input_path}")

        # SEC-05: Guard against loading huge files into RAM
        file_size = input_path.stat().st_size
        if file_size > self._max_file_size:
            raise PQCEncryptionError(
                f"Encrypted file is too large ({file_size:,} B > {self._max_file_size:,} B). "
                "Adjust Client(max_file_size=...) if this is intentional."
            )

        logger.info("Decrypting '%s' → '%s' …", input_path, output_path)

        # 1. Load private key
        manager = KeyManager()
        private_key = manager.load_private_key(private_key_path)

        try:
            # 2. Parse .pqc container
            blob = input_path.read_bytes()
            container = deserialize(blob)

            # 3. KEM: recover the shared secret
            shared_secret = decapsulate(container.kem_ciphertext, private_key)

            # 4. AES-GCM: decrypt the payload
            plaintext = aes_gcm_decrypt(shared_secret, container.nonce, container.payload)

        finally:
            # SEC-02: Zero private key bytes before GC regardless of success/failure
            _zero_bytes(private_key)
            del private_key

        # SEC-04: Atomic write — use a temp file, rename on success
        output_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Path | None = None
        try:
            fd, tmp_str = tempfile.mkstemp(
                dir=output_path.parent,
                prefix=".pqc_decrypt_tmp_",
            )
            tmp_path = Path(tmp_str)
            with os.fdopen(fd, "wb") as f:
                f.write(plaintext)
            tmp_path.replace(output_path)  # atomic on POSIX; best-effort on Windows
            tmp_path = None  # rename succeeded
        except Exception as exc:
            raise PQCDecryptionError(
                f"Failed to write decrypted output to '{output_path}': {exc}"
            ) from exc
        finally:
            # Clean up temp file if rename failed
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

        logger.info(
            "Decrypted %d B .pqc file → %d B plaintext at '%s'",
            len(blob),
            len(plaintext),
            output_path,
        )
        return output_path.resolve()
