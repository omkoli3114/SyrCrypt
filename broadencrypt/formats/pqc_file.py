"""
PQC Secure — ``.pqc`` binary file format serialization / deserialization.

File Format Specifications:
----------------------------

Version 1 (Single-Block):
- Magic: "PQC\x01" (4 bytes)
- Version: 1 (1 byte)
- Algorithm: "ML-KEM-768" (16 bytes, null-padded ASCII)
- KEM CT Len: uint32 (4 bytes)
- KEM Ciphertext: variable (e.g. 1088 bytes)
- Nonce: 12 bytes
- Payload: AES-GCM ciphertext + 16-byte tag

Version 2 (Streaming):
- Magic: "PQC\x01" (4 bytes)
- Version: 2 (1 byte)
- Algorithm: "ML-KEM-768" (16 bytes, null-padded ASCII)
- KEM CT Len: uint32 (4 bytes)
- Chunk Size: uint32 (4 bytes)
- KEM Ciphertext: variable (e.g. 1088 bytes)
- Base Nonce: 12 bytes
- Payload: Sequenced payload chunks

Version 3 (HKDF + Encrypted DEK Envelope):
- Magic: "PQC\x01" (4 bytes)
- Version: 3 (1 byte)
- Algorithm: "ML-KEM-768" (16 bytes, null-padded ASCII)
- KEM CT Len: uint32 (4 bytes)
- Chunk Size: uint32 (4 bytes, 0 for single-block, >0 for streaming)
- KEM Ciphertext: variable (e.g. 1088 bytes)
- Base Nonce: 12 bytes
- Encrypted DEK: 48 bytes (32-byte encrypted DEK + 16-byte tag)
- Payload: AES-GCM encrypted payload (single-block or chunked)
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from typing import ClassVar

from broadencrypt.exceptions import PQCFormatError

logger = logging.getLogger(__name__)

MAGIC: bytes = b"PQC\x01"
FORMAT_VERSION: int = 1
HEADER_SIZE: int = 25  # Legacy/V1 fixed header size
ALGORITHM_FIELD_SIZE: int = 16
NONCE_SIZE: int = 12
MAX_KEM_CT_SIZE: int = 4096
MIN_PAYLOAD_SIZE: int = 16


@dataclass(frozen=True)
class PQCContainer:
    version: int
    algorithm: str
    kem_ciphertext: bytes
    nonce: bytes
    payload: bytes
    chunk_size: int = 0
    encrypted_dek: bytes = b""

    SUPPORTED_VERSIONS: ClassVar[set[int]] = {1, 2, 3}


def serialize_header(
    kem_ciphertext: bytes,
    nonce: bytes,
    chunk_size: int = 0,
    algorithm: str = "ML-KEM-768",
    version: int = 3,
    encrypted_dek: bytes | None = None,
) -> bytes:
    """
    Serialize the header of a .pqc file.
    """
    alg_bytes = algorithm.encode("ascii")
    if len(alg_bytes) > ALGORITHM_FIELD_SIZE:
        raise PQCFormatError(
            f"Algorithm name '{algorithm}' exceeds {ALGORITHM_FIELD_SIZE} bytes."
        )
    if len(nonce) != NONCE_SIZE:
        raise PQCFormatError(
            f"Nonce must be {NONCE_SIZE} bytes, got {len(nonce)} bytes."
        )

    alg_padded = alg_bytes.ljust(ALGORITHM_FIELD_SIZE, b"\x00")

    if version == 1:
        header = struct.pack(">4sB16sI", MAGIC, 1, alg_padded, len(kem_ciphertext))
        prefix = header + kem_ciphertext + nonce
    elif version == 2:
        header = struct.pack(">4sB16sII", MAGIC, 2, alg_padded, len(kem_ciphertext), chunk_size)
        prefix = header + kem_ciphertext + nonce
    elif version == 3:
        if encrypted_dek is None:
            raise PQCFormatError("encrypted_dek is required for Version 3 format")
        if len(encrypted_dek) != 48:
            raise PQCFormatError(
                f"encrypted_dek must be exactly 48 bytes, got {len(encrypted_dek)} bytes."
            )
        header = struct.pack(">4sB16sII", MAGIC, 3, alg_padded, len(kem_ciphertext), chunk_size)
        prefix = header + kem_ciphertext + nonce + encrypted_dek
    else:
        raise PQCFormatError(f"Unsupported format version {version}")

    return prefix


def parse_header(data: bytes) -> tuple[int, str, bytes, bytes, int, int, bytes]:
    """
    Parse a .pqc header. Returns:
    (version, algorithm, kem_ciphertext, nonce, chunk_size, offset, encrypted_dek)
    """
    if len(data) < 5:
        raise PQCFormatError(
            f"File too small to be a valid .pqc container ({len(data)} bytes)."
        )

    magic = data[0:4]
    if magic != MAGIC:
        raise PQCFormatError(
            f"Invalid magic bytes: expected {MAGIC!r}, got {magic!r}. "
            "Is this a .pqc file?"
        )

    version = data[4]
    if version not in PQCContainer.SUPPORTED_VERSIONS:
        raise PQCFormatError(
            f"Unsupported .pqc format version {version}. "
            f"This SDK supports versions: {sorted(PQCContainer.SUPPORTED_VERSIONS)}."
        )

    if version == 1:
        header_size = 25
        if len(data) < header_size:
            raise PQCFormatError("Truncated header.")
        _, _, alg_padded, kem_ct_len = struct.unpack(">4sB16sI", data[:header_size])
        chunk_size = 0
    else:
        header_size = 29
        if len(data) < header_size:
            raise PQCFormatError("Truncated header.")
        _, _, alg_padded, kem_ct_len, chunk_size = struct.unpack(">4sB16sII", data[:header_size])

    if kem_ct_len > MAX_KEM_CT_SIZE:
        raise PQCFormatError(
            f"KEM ciphertext length {kem_ct_len} B exceeds maximum allowed "
            f"{MAX_KEM_CT_SIZE} B."
        )

    try:
        algorithm = alg_padded.rstrip(b"\x00").decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        raise PQCFormatError(
            f"Algorithm field contains non-ASCII bytes: {exc}."
        ) from exc

    offset = header_size
    encrypted_dek_len = 48 if version == 3 else 0
    expected_total = header_size + kem_ct_len + NONCE_SIZE + encrypted_dek_len

    if len(data) < expected_total:
        raise PQCFormatError(
            f"File is truncated: expected at least {expected_total} bytes, "
            f"got {len(data)} bytes."
        )

    kem_ciphertext = data[offset : offset + kem_ct_len]
    offset += kem_ct_len

    nonce = data[offset : offset + NONCE_SIZE]
    offset += NONCE_SIZE

    if version == 3:
        encrypted_dek = data[offset : offset + 48]
        offset += 48
    else:
        encrypted_dek = b""

    return version, algorithm, kem_ciphertext, nonce, chunk_size, offset, encrypted_dek


def serialize(
    kem_ciphertext: bytes,
    nonce: bytes,
    payload: bytes,
    algorithm: str = "ML-KEM-768",
) -> bytes:
    """
    Legacy helper: Serialize encryption artifacts into Version 1 blob.
    """
    header_and_keys = serialize_header(
        kem_ciphertext=kem_ciphertext,
        nonce=nonce,
        chunk_size=0,
        algorithm=algorithm,
        version=1,
    )
    return header_and_keys + payload


def deserialize(data: bytes) -> PQCContainer:
    """
    Deserialize a .pqc binary blob.
    """
    version, algorithm, kem_ciphertext, nonce, chunk_size, offset, encrypted_dek = parse_header(data)
    payload = data[offset:]

    if version == 1 and len(payload) < MIN_PAYLOAD_SIZE:
        raise PQCFormatError(
            f"Payload section too small ({len(payload)} B < {MIN_PAYLOAD_SIZE} B)."
        )

    return PQCContainer(
        version=version,
        algorithm=algorithm,
        kem_ciphertext=kem_ciphertext,
        nonce=nonce,
        payload=payload,
        chunk_size=chunk_size,
        encrypted_dek=encrypted_dek,
    )
