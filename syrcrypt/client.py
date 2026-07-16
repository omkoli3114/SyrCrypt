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
>>> from syrcrypt import Client
>>> client = Client()
>>> client.generate_keys(output_dir="./keys")
>>> client.encrypt_file("secret.txt", "secret.pqc", "keys/key_public.key")
>>> client.decrypt_file("secret.pqc", "recovered.txt", "keys/key_private.key")
"""

from __future__ import annotations

import ctypes
import logging
import os
import struct
import tempfile
from pathlib import Path

from syrcrypt.crypto.kem import decapsulate, encapsulate, generate_keypair
from syrcrypt.crypto.symmetric import aes_gcm_decrypt, aes_gcm_encrypt, hkdf_derive
from syrcrypt.exceptions import PQCDecryptionError, PQCEncryptionError, PQCFormatError
from syrcrypt.formats.pqc_file import deserialize, serialize, serialize_header, parse_header
from syrcrypt.keys.manager import KeyManager

logger = logging.getLogger(__name__)

# SEC-05: Maximum plaintext / ciphertext file size loaded into memory at once.
# Default: 512 MB. Prevents accidental OOM on huge files.
MAX_FILE_SIZE: int = 512 * 1024 * 1024  # 512 MB


def _zero_bytes(data: bytes) -> None:
    """
    SEC-02: Overwrite *data*'s underlying memory buffer with zeros.

    Python ``bytes`` objects are immutable and their buffer is normally
    managed by the GC.  This uses ``ctypes`` to reach into the raw buffer
    and zero it in place before the object is collected.

    To avoid corrupting Python's shared internal character/empty-string caches,
    zeroing is only performed for data arrays of length >= 8 bytes.
    """
    if not isinstance(data, bytes) or len(data) < 8:
        return
    try:
        import sys
        addr = id(data) + (sys.getsizeof(data) - len(data) - 1)
        ctypes.memset(addr, 0, len(data))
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
        stream_threshold: int = 10 * 1024 * 1024,
    ) -> None:
        self._key_name = key_name
        self._max_file_size = max_file_size
        self._stream_threshold = stream_threshold
        logger.debug(
            "Client initialised (key_name=%r, max_file_size=%d, stream_threshold=%d)",
            key_name,
            max_file_size,
            stream_threshold,
        )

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
        try:
            manager = KeyManager(output_dir=output_dir)
            pub_path, priv_path = manager.save_keypair(public_key, private_key, name=effective_name)
        finally:
            _zero_bytes(private_key)
            del private_key

        logger.info("Keypair written → %s, %s", pub_path, priv_path)
        return pub_path, priv_path

    def encrypt_file(
        self,
        input_path: str | Path,
        output_path: str | Path,
        public_key_path: str | Path,
    ) -> Path:
        """
        Encrypt *input_path* and write a self-contained ``.pqc`` file (Version 3)
        to *output_path*.
        """
        input_path = Path(input_path)
        output_path = Path(output_path)
        public_key_path = Path(public_key_path)

        if not input_path.exists():
            raise FileNotFoundError(f"Input file not found: {input_path}")

        file_size = input_path.stat().st_size
        use_streaming = file_size > self._stream_threshold

        # SEC-05: Guard against loading huge files into RAM (only for Version 1/single-block mode)
        if not use_streaming and file_size > self._max_file_size:
            raise PQCEncryptionError(
                f"Input file is too large ({file_size:,} B > {self._max_file_size:,} B). "
                "Adjust Client(max_file_size=...) if this is intentional."
            )

        logger.info("Encrypting '%s' → '%s' …", input_path, output_path)

        # 1. Load public key
        manager = KeyManager()
        public_key = manager.load_public_key(public_key_path)

        # 2. KEM: derive KEM shared secret and ciphertext
        kem_ciphertext, shared_secret = encapsulate(public_key)

        # 3. Generate a random DEK (32 bytes) and Base Nonce (12 bytes)
        dek = os.urandom(32)
        base_nonce = os.urandom(12)

        # 4. Derive KEK via HKDF-SHA256
        kek = hkdf_derive(
            ikm=shared_secret,
            salt=base_nonce,
            info=b"SyrCrypt KEK Derivation",
            length=32,
        )

        try:
            # 5. Encrypt DEK with KEK
            _, encrypted_dek = aes_gcm_encrypt(
                key=kek,
                plaintext=dek,
                nonce=base_nonce,
                associated_data=b"SyrCrypt DEK Envelope",
            )

            output_path.parent.mkdir(parents=True, exist_ok=True)

            if use_streaming:
                chunk_size = 1 * 1024 * 1024  # 1 MB chunk size
                header_bytes = serialize_header(
                    kem_ciphertext=kem_ciphertext,
                    nonce=base_nonce,
                    chunk_size=chunk_size,
                    version=3,
                    encrypted_dek=encrypted_dek,
                )

                with open(output_path, "wb") as out_f:
                    out_f.write(header_bytes)

                    with open(input_path, "rb") as in_f:
                        chunk_index = 0
                        chunk = in_f.read(chunk_size)
                        
                        while True:
                            next_chunk = in_f.read(chunk_size)
                            is_last = 1 if not next_chunk else 0

                            ad = struct.pack(">IB", chunk_index, is_last)
                            chunk_nonce = base_nonce[:8] + struct.pack(">I", chunk_index)

                            _, encrypted_chunk = aes_gcm_encrypt(
                                dek, chunk, chunk_nonce, ad
                            )
                            payload_len = len(encrypted_chunk)
                            out_f.write(struct.pack(">I", payload_len) + encrypted_chunk)

                            if is_last:
                                break

                            chunk = next_chunk
                            chunk_index += 1

                logger.info(
                    "Stream-encrypted (v3) '%s' → '%s'",
                    input_path,
                    output_path,
                )
            else:
                # Single Block Mode (Version 3)
                plaintext = input_path.read_bytes()
                _, encrypted_payload = aes_gcm_encrypt(
                    key=dek,
                    plaintext=plaintext,
                    nonce=base_nonce,
                )

                # Bundle into Version 3 container
                blob = serialize_header(
                    kem_ciphertext=kem_ciphertext,
                    nonce=base_nonce,
                    chunk_size=0,
                    algorithm="ML-KEM-768",
                    version=3,
                    encrypted_dek=encrypted_dek,
                ) + encrypted_payload

                # Write output
                output_path.write_bytes(blob)

                logger.info(
                    "Encrypted (v3) %d B → %d B .pqc file at '%s'",
                    len(plaintext),
                    len(blob),
                    output_path,
                )
        finally:
            _zero_bytes(shared_secret)
            _zero_bytes(dek)
            _zero_bytes(kek)
            del shared_secret, dek, kek

        return output_path.resolve()

    def decrypt_file(
        self,
        input_path: str | Path,
        output_path: str | Path,
        private_key_path: str | Path,
    ) -> Path:
        """
        Decrypt a ``.pqc`` file and write the recovered plaintext to *output_path*.
        Supports Version 1, 2, and 3 formats.
        """
        input_path = Path(input_path)
        output_path = Path(output_path)
        private_key_path = Path(private_key_path)

        if not input_path.exists():
            raise FileNotFoundError(f"Encrypted file not found: {input_path}")

        # 1. Load private key
        manager = KeyManager()
        private_key = manager.load_private_key(private_key_path)

        tmp_path: Path | None = None
        try:
            # Parse header prefix to determine version and setup
            with open(input_path, "rb") as in_f:
                # Version 3 header size is 1177 bytes, let's read plenty
                prefix = in_f.read(1177 + 4096)
                
            version, algorithm, kem_ciphertext, nonce, chunk_size, offset, encrypted_dek = parse_header(prefix)

            # SEC-05: Guard against loading huge files into RAM (only for Version 1/3 single-block mode)
            file_size = input_path.stat().st_size
            is_streaming = (version == 2) or (version == 3 and chunk_size > 0)
            if not is_streaming and file_size > self._max_file_size:
                raise PQCEncryptionError(
                    f"Encrypted file is too large ({file_size:,} B > {self._max_file_size:,} B). "
                    "Adjust Client(max_file_size=...) if this is intentional."
                )

            # 2. KEM: recover the shared secret
            shared_secret = decapsulate(kem_ciphertext, private_key)
            sym_key = None
            kek = None

            # 3. Determine symmetric decryption key
            if version == 1 or version == 2:
                # Raw shared secret is the symmetric key
                sym_key = shared_secret
            elif version == 3:
                # Derive KEK and decrypt DEK to get sym_key
                kek = hkdf_derive(
                    ikm=shared_secret,
                    salt=nonce,
                    info=b"SyrCrypt KEK Derivation",
                    length=32,
                )
                sym_key = aes_gcm_decrypt(
                    key=kek,
                    nonce=nonce,
                    ciphertext=encrypted_dek,
                    associated_data=b"SyrCrypt DEK Envelope",
                )
            else:
                raise PQCFormatError(f"Unsupported format version {version}")

            # SEC-04: Atomic write — use a temp file, rename on success
            output_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_str = tempfile.mkstemp(
                dir=output_path.parent,
                prefix=".pqc_decrypt_tmp_",
            )
            tmp_path = Path(tmp_str)

            if is_streaming:
                # Stream decrypt chunk by chunk
                with os.fdopen(fd, "wb") as out_f, open(input_path, "rb") as in_f:
                    in_f.seek(offset)
                    
                    chunk_index = 0
                    len_bytes = in_f.read(4)
                    if not len_bytes:
                        raise PQCDecryptionError("Empty file or missing chunk payload.")

                    while True:
                        if len(len_bytes) < 4:
                            raise PQCDecryptionError("Truncated chunk length prefix.")
                        payload_len = struct.unpack(">I", len_bytes)[0]

                        payload = in_f.read(payload_len)
                        if len(payload) < payload_len:
                            raise PQCDecryptionError("Truncated chunk payload.")

                        next_len_bytes = in_f.read(4)
                        is_last = 1 if not next_len_bytes else 0

                        ad = struct.pack(">IB", chunk_index, is_last)
                        chunk_nonce = nonce[:8] + struct.pack(">I", chunk_index)

                        plaintext_chunk = aes_gcm_decrypt(
                            sym_key, chunk_nonce, payload, ad
                        )
                        out_f.write(plaintext_chunk)

                        if is_last:
                            extra = in_f.read(1)
                            if extra:
                                raise PQCDecryptionError(
                                    "Extra data found after the final authenticated chunk."
                                )
                            break

                        len_bytes = next_len_bytes
                        chunk_index += 1
            else:
                # Single Block Decrypt
                payload = prefix[offset:]
                with open(input_path, "rb") as in_f:
                    in_f.seek(len(prefix))
                    payload += in_f.read()

                plaintext = aes_gcm_decrypt(sym_key, nonce, payload)
                with os.fdopen(fd, "wb") as out_f:
                    out_f.write(plaintext)

            tmp_path.replace(output_path)  # atomic swap
            tmp_path = None

        finally:
            # SEC-02: Zero private key bytes before GC
            _zero_bytes(private_key)
            del private_key

            if 'shared_secret' in locals() and shared_secret is not None:
                _zero_bytes(shared_secret)
            if 'kek' in locals() and kek is not None:
                _zero_bytes(kek)
            if 'sym_key' in locals() and sym_key is not None and sym_key is not shared_secret:
                _zero_bytes(sym_key)
            
            # Clean up temp file if rename failed
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

        logger.info(
            "Decrypted '%s' → '%s'",
            input_path,
            output_path,
        )
        return output_path.resolve()

    def rotate_key(
        self,
        input_path: str | Path,
        output_path: str | Path,
        old_private_key_path: str | Path,
        new_public_key_path: str | Path,
    ) -> Path:
        """
        Rotate the recipient key of a Version 3 .pqc file.
        Payload is copied directly without decryption/re-encryption.
        """
        input_path = Path(input_path)
        output_path = Path(output_path)
        old_private_key_path = Path(old_private_key_path)
        new_public_key_path = Path(new_public_key_path)

        if not input_path.exists():
            raise FileNotFoundError(f"Encrypted file not found: {input_path}")

        manager = KeyManager()
        old_private_key = manager.load_private_key(old_private_key_path)
        new_public_key = manager.load_public_key(new_public_key_path)

        # Read the file header prefix
        with open(input_path, "rb") as f_in:
            prefix = f_in.read(1177 + 4096)

        temp_name = None
        try:
            version, algorithm, kem_ciphertext, nonce, chunk_size, offset, encrypted_dek = parse_header(prefix)
            if version != 3:
                raise PQCFormatError("Key rotation is only supported for Version 3 .pqc files.")

            # 1. Recover DEK
            old_shared_secret = decapsulate(kem_ciphertext, old_private_key)
            old_kek = hkdf_derive(
                ikm=old_shared_secret,
                salt=nonce,
                info=b"SyrCrypt KEK Derivation",
                length=32,
            )
            dek = aes_gcm_decrypt(
                key=old_kek,
                nonce=nonce,
                ciphertext=encrypted_dek,
                associated_data=b"SyrCrypt DEK Envelope",
            )

            # 2. Encapsulate for new public key
            new_kem_ciphertext, new_shared_secret = encapsulate(new_public_key)

            # 3. Derive new KEK and encrypt the same DEK using existing nonce
            new_kek = hkdf_derive(
                ikm=new_shared_secret,
                salt=nonce,
                info=b"SyrCrypt KEK Derivation",
                length=32,
            )
            _, new_encrypted_dek = aes_gcm_encrypt(
                key=new_kek,
                plaintext=dek,
                nonce=nonce,
                associated_data=b"SyrCrypt DEK Envelope",
            )

            # 4. Serialize the new Version 3 header
            new_header = serialize_header(
                kem_ciphertext=new_kem_ciphertext,
                nonce=nonce,
                chunk_size=chunk_size,
                algorithm="ML-KEM-768",
                version=3,
                encrypted_dek=new_encrypted_dek,
            )

            # 6. Write new header and copy the payload from input to output
            temp_dir = output_path.parent
            temp_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=temp_dir, delete=False, prefix=".pqc_rotate_tmp_") as f_temp:
                f_temp.write(new_header)
                
                # Copy payload bytes
                with open(input_path, "rb") as f_in:
                    f_in.seek(offset)
                    while True:
                        buf = f_in.read(1 * 1024 * 1024)  # 1 MB blocks
                        if not buf:
                            break
                        f_temp.write(buf)

                temp_name = f_temp.name

            # Atomic swap
            os.replace(temp_name, output_path)
            temp_name = None

        except Exception as exc:
            if temp_name is not None and os.path.exists(temp_name):
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass
            raise exc
        finally:
            _zero_bytes(old_private_key)
            del old_private_key

            if 'old_shared_secret' in locals() and old_shared_secret is not None:
                _zero_bytes(old_shared_secret)
            if 'old_kek' in locals() and old_kek is not None:
                _zero_bytes(old_kek)
            if 'dek' in locals() and dek is not None:
                _zero_bytes(dek)
            if 'new_shared_secret' in locals() and new_shared_secret is not None:
                _zero_bytes(new_shared_secret)
            if 'new_kek' in locals() and new_kek is not None:
                _zero_bytes(new_kek)

        logger.info(
            "Rotated key for '%s' → '%s'",
            input_path,
            output_path,
        )
        return output_path.resolve()
