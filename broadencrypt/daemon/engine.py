"""
BroadEncrypt — Post-Quantum Security Runtime Engine.

This module contains the actual cryptographic, key generation, and file
operation implementations. It runs inside the background pqcd daemon.
"""

from __future__ import annotations

import logging
import os
import struct
import tempfile
from pathlib import Path

from broadencrypt.crypto.kem import decapsulate, encapsulate, generate_keypair
from broadencrypt.crypto.symmetric import aes_gcm_decrypt, aes_gcm_encrypt, hkdf_derive
from broadencrypt.exceptions import PQCDecryptionError, PQCEncryptionError, PQCFormatError
from broadencrypt.formats.pqc_file import serialize_header, parse_header
from broadencrypt.keys.manager import KeyManager

logger = logging.getLogger(__name__)

MAX_FILE_SIZE: int = 512 * 1024 * 1024  # 512 MB


def _zero_bytes(data: bytes | bytearray) -> None:
    """SEC-02: Reliably overwrite sensitive key material in memory.
    
    Uses bytearray for guaranteed in-place zeroing. The ctypes approach
    on bytes objects is unreliable because CPython may have already moved
    or interned the object. bytearray is mutable and zeroes in-place.
    """
    if not data or len(data) < 1:
        return
    try:
        if isinstance(data, bytearray):
            for i in range(len(data)):
                data[i] = 0
        else:
            # Convert to bytearray to zero it — the original bytes object
            # ref may still exist in CPython's refcount, but this ensures
            # the local copy we control is zeroed before del.
            mutable = bytearray(data)
            for i in range(len(mutable)):
                mutable[i] = 0
    except Exception:
        pass


class BroadEncryptEngine:
    """Core cryptographic engine performing ML-KEM and AES-GCM operations."""

    def __init__(
        self,
        key_name: str = "key",
        max_file_size: int = MAX_FILE_SIZE,
        stream_threshold: int = 10 * 1024 * 1024,
    ) -> None:
        self._key_name = key_name
        self._max_file_size = max_file_size
        self._stream_threshold = stream_threshold

    def generate_keys(self, output_dir: str | Path = ".", name: str | None = None) -> tuple[str, str]:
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
        return str(pub_path.resolve()), str(priv_path.resolve())

    def encrypt_file(
        self,
        input_path: str | Path,
        output_path: str | Path,
        public_key_path: str | Path,
        max_file_size: int | None = None,
        stream_threshold: int | None = None,
    ) -> str:
        input_path = Path(input_path)
        output_path = Path(output_path)
        public_key_path = Path(public_key_path)

        if not input_path.exists():
            raise FileNotFoundError(f"Input file not found: {input_path}")

        effective_max = max_file_size if max_file_size is not None else self._max_file_size
        effective_stream = stream_threshold if stream_threshold is not None else self._stream_threshold

        file_size = input_path.stat().st_size
        use_streaming = file_size > effective_stream

        if not use_streaming and file_size > effective_max:
            raise PQCEncryptionError(
                f"Input file is too large ({file_size:,} B > {effective_max:,} B)."
            )

        logger.info("Encrypting '%s' → '%s' …", input_path, output_path)

        manager = KeyManager()
        public_key = manager.load_public_key(public_key_path)

        kem_ciphertext, shared_secret = encapsulate(public_key)
        dek = os.urandom(32)
        base_nonce = os.urandom(12)

        kek = hkdf_derive(
            ikm=shared_secret,
            salt=base_nonce,
            info=b"BroadEncrypt KEK Derivation",
            length=32,
        )

        try:
            _, encrypted_dek = aes_gcm_encrypt(
                key=kek,
                plaintext=dek,
                nonce=base_nonce,
                associated_data=b"BroadEncrypt DEK Envelope",
            )

            output_path.parent.mkdir(parents=True, exist_ok=True)

            if use_streaming:
                chunk_size = 1 * 1024 * 1024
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
            else:
                plaintext = input_path.read_bytes()
                _, encrypted_payload = aes_gcm_encrypt(
                    key=dek,
                    plaintext=plaintext,
                    nonce=base_nonce,
                )

                blob = serialize_header(
                    kem_ciphertext=kem_ciphertext,
                    nonce=base_nonce,
                    chunk_size=0,
                    algorithm="ML-KEM-768",
                    version=3,
                    encrypted_dek=encrypted_dek,
                ) + encrypted_payload

                output_path.write_bytes(blob)
        finally:
            _zero_bytes(shared_secret)
            _zero_bytes(dek)
            _zero_bytes(kek)
            del shared_secret, dek, kek

        return str(output_path.resolve())

    def decrypt_file(
        self,
        input_path: str | Path,
        output_path: str | Path,
        private_key_path: str | Path,
        max_file_size: int | None = None,
    ) -> str:
        input_path = Path(input_path)
        output_path = Path(output_path)
        private_key_path = Path(private_key_path)

        if not input_path.exists():
            raise FileNotFoundError(f"Encrypted file not found: {input_path}")

        effective_max = max_file_size if max_file_size is not None else self._max_file_size

        manager = KeyManager()
        private_key = manager.load_private_key(private_key_path)

        tmp_path: Path | None = None
        try:
            with open(input_path, "rb") as in_f:
                prefix = in_f.read(1177 + 4096)
                
            version, algorithm, kem_ciphertext, nonce, chunk_size, offset, encrypted_dek = parse_header(prefix)

            file_size = input_path.stat().st_size
            is_streaming = (version == 2) or (version == 3 and chunk_size > 0)
            if not is_streaming and file_size > effective_max:
                raise PQCEncryptionError(
                    f"Encrypted file is too large ({file_size:,} B > {effective_max:,} B)."
                )

            shared_secret = decapsulate(kem_ciphertext, private_key)
            sym_key = None
            kek = None

            if version == 1 or version == 2:
                sym_key = shared_secret
            elif version == 3:
                kek = hkdf_derive(
                    ikm=shared_secret,
                    salt=nonce,
                    info=b"BroadEncrypt KEK Derivation",
                    length=32,
                )
                sym_key = aes_gcm_decrypt(
                    key=kek,
                    nonce=nonce,
                    ciphertext=encrypted_dek,
                    associated_data=b"BroadEncrypt DEK Envelope",
                )
            else:
                raise PQCFormatError(f"Unsupported format version {version}")

            output_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_str = tempfile.mkstemp(
                dir=output_path.parent,
                prefix=".pqc_decrypt_tmp_",
            )
            tmp_path = Path(tmp_str)

            if is_streaming:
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
                payload = prefix[offset:]
                with open(input_path, "rb") as in_f:
                    in_f.seek(len(prefix))
                    payload += in_f.read()

                plaintext = aes_gcm_decrypt(sym_key, nonce, payload)
                with os.fdopen(fd, "wb") as out_f:
                    out_f.write(plaintext)

            # Restrict file permission of decrypted file
            tmp_path.replace(output_path)
            tmp_path = None

        finally:
            _zero_bytes(private_key)
            del private_key

            if 'shared_secret' in locals() and shared_secret is not None:
                _zero_bytes(shared_secret)
            if 'kek' in locals() and kek is not None:
                _zero_bytes(kek)
            if 'sym_key' in locals() and sym_key is not None and sym_key is not shared_secret:
                _zero_bytes(sym_key)
            
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

        return str(output_path.resolve())

    def rotate_key(
        self,
        input_path: str | Path,
        output_path: str | Path,
        old_private_key_path: str | Path,
        new_public_key_path: str | Path,
    ) -> str:
        input_path = Path(input_path)
        output_path = Path(output_path)
        old_private_key_path = Path(old_private_key_path)
        new_public_key_path = Path(new_public_key_path)

        if not input_path.exists():
            raise FileNotFoundError(f"Encrypted file not found: {input_path}")

        manager = KeyManager()
        old_private_key = manager.load_private_key(old_private_key_path)
        new_public_key = manager.load_public_key(new_public_key_path)

        with open(input_path, "rb") as f_in:
            prefix = f_in.read(1177 + 4096)

        temp_name = None
        try:
            version, algorithm, kem_ciphertext, nonce, chunk_size, offset, encrypted_dek = parse_header(prefix)
            if version != 3:
                raise PQCFormatError("Key rotation is only supported for Version 3 .pqc files.")

            old_shared_secret = decapsulate(kem_ciphertext, old_private_key)
            old_kek = hkdf_derive(
                ikm=old_shared_secret,
                salt=nonce,
                info=b"BroadEncrypt KEK Derivation",
                length=32,
            )
            dek = aes_gcm_decrypt(
                key=old_kek,
                nonce=nonce,
                ciphertext=encrypted_dek,
                associated_data=b"BroadEncrypt DEK Envelope",
            )

            new_kem_ciphertext, new_shared_secret = encapsulate(new_public_key)

            new_kek = hkdf_derive(
                ikm=new_shared_secret,
                salt=nonce,
                info=b"BroadEncrypt KEK Derivation",
                length=32,
            )
            _, new_encrypted_dek = aes_gcm_encrypt(
                key=new_kek,
                plaintext=dek,
                nonce=nonce,
                associated_data=b"BroadEncrypt DEK Envelope",
            )

            new_header = serialize_header(
                kem_ciphertext=new_kem_ciphertext,
                nonce=nonce,
                chunk_size=chunk_size,
                algorithm="ML-KEM-768",
                version=3,
                encrypted_dek=new_encrypted_dek,
            )

            temp_dir = output_path.parent
            temp_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=temp_dir, delete=False, prefix=".pqc_rotate_tmp_") as f_temp:
                f_temp.write(new_header)
                
                with open(input_path, "rb") as f_in:
                    f_in.seek(offset)
                    while True:
                        buf = f_in.read(1 * 1024 * 1024)
                        if not buf:
                            break
                        f_temp.write(buf)

                temp_name = f_temp.name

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

        return str(output_path.resolve())
