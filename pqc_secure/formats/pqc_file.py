"""
PQC Secure — ``.pqc`` binary file format serialization / deserialization.

File Format Specification (v1)
-------------------------------

All multi-byte integers are big-endian.

+-------------+-----------+----------------------------------------------+
| Field       | Size      | Description                                  |
+=============+===========+==============================================+
| Magic       | 4 bytes   | ``PQC\\x01`` — format identifier             |
+-------------+-----------+----------------------------------------------+
| Version     | 1 byte    | Format version (currently ``1``)             |
+-------------+-----------+----------------------------------------------+
| Algorithm   | 16 bytes  | Null-padded ASCII, e.g. ``ML-KEM-768``       |
+-------------+-----------+----------------------------------------------+
| KEM CT Len  | 4 bytes   | ``uint32`` — length of the KEM ciphertext    |
+-------------+-----------+----------------------------------------------+
| KEM CT      | variable  | Raw KEM ciphertext bytes                     |
+-------------+-----------+----------------------------------------------+
| Nonce       | 12 bytes  | AES-GCM nonce                                |
+-------------+-----------+----------------------------------------------+
| Payload     | remaining | AES-GCM ciphertext + 16-byte auth tag        |
+-------------+-----------+----------------------------------------------+

Total overhead (ML-KEM-768): 4 + 1 + 16 + 4 + 1088 + 12 = 1125 bytes.

Security
--------
- ``kem_ct_len`` is bounded to :data:`MAX_KEM_CT_SIZE` to prevent DoS via
  memory exhaustion (SEC-03).
- The algorithm field is decoded strictly; replacement characters are rejected
  to prevent algorithm confusion attacks (SEC-06).
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass
from typing import ClassVar

from pqc_secure.exceptions import PQCFormatError

logger = logging.getLogger(__name__)

#: Magic bytes that begin every ``.pqc`` file.
MAGIC: bytes = b"PQC\x01"

#: Current format version written to new files.
FORMAT_VERSION: int = 1

#: Fixed field: algorithm name padded / truncated to this many bytes.
ALGORITHM_FIELD_SIZE: int = 16

#: Fixed field: AES-GCM nonce size.
NONCE_SIZE: int = 12

#: SEC-03: Maximum accepted KEM ciphertext length.
#: ML-KEM-768 produces exactly 1088 bytes. We cap at 4096 to allow for
#: future algorithms while blocking gigabyte-sized allocations.
MAX_KEM_CT_SIZE: int = 4096

#: Minimum payload size: at least the 16-byte AES-GCM authentication tag.
MIN_PAYLOAD_SIZE: int = 16

# Struct layout for the fixed header:
#   4s — magic
#   B  — version (uint8)
#   16s — algorithm (null-padded ASCII)
#   I  — KEM CT length (uint32, big-endian)
_HEADER_STRUCT = struct.Struct(">4sB16sI")
HEADER_SIZE: int = _HEADER_STRUCT.size  # 4+1+16+4 = 25 bytes


@dataclass(frozen=True)
class PQCContainer:
    """
    In-memory representation of a ``.pqc`` encrypted file.

    Attributes
    ----------
    version:
        Format version read from the file header.
    algorithm:
        KEM algorithm name string (e.g. ``"ML-KEM-768"``).
    kem_ciphertext:
        Raw KEM ciphertext bytes.
    nonce:
        AES-GCM nonce (12 bytes).
    payload:
        AES-GCM ciphertext including the 16-byte authentication tag.
    """

    version: int
    algorithm: str
    kem_ciphertext: bytes
    nonce: bytes
    payload: bytes

    #: Supported format versions that this implementation can read.
    SUPPORTED_VERSIONS: ClassVar[set[int]] = {1}


def serialize(
    kem_ciphertext: bytes,
    nonce: bytes,
    payload: bytes,
    algorithm: str = "ML-KEM-768",
) -> bytes:
    """
    Serialize encryption artifacts into a ``.pqc`` binary blob.

    Parameters
    ----------
    kem_ciphertext:
        KEM ciphertext from :func:`~pqc_secure.crypto.kem.encapsulate`.
    nonce:
        AES-GCM nonce (12 bytes) from :func:`~pqc_secure.crypto.symmetric.aes_gcm_encrypt`.
    payload:
        AES-GCM ciphertext + auth tag.
    algorithm:
        KEM algorithm name to embed. Defaults to ``"ML-KEM-768"``.

    Returns
    -------
    bytes
        Complete ``.pqc`` file contents ready to write to disk.

    Raises
    ------
    PQCFormatError
        If *algorithm* name exceeds :data:`ALGORITHM_FIELD_SIZE` bytes or
        *nonce* is not :data:`NONCE_SIZE` bytes.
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

    # Pad algorithm name to fixed width
    alg_padded = alg_bytes.ljust(ALGORITHM_FIELD_SIZE, b"\x00")

    header = _HEADER_STRUCT.pack(MAGIC, FORMAT_VERSION, alg_padded, len(kem_ciphertext))
    blob = header + kem_ciphertext + nonce + payload

    logger.debug(
        "Serialized .pqc container: header=%d B, kem_ct=%d B, nonce=%d B, payload=%d B → total=%d B",
        HEADER_SIZE,
        len(kem_ciphertext),
        len(nonce),
        len(payload),
        len(blob),
    )
    return blob


def deserialize(data: bytes) -> PQCContainer:
    """
    Deserialize a ``.pqc`` binary blob into a :class:`PQCContainer`.

    Parameters
    ----------
    data:
        Raw bytes read from a ``.pqc`` file.

    Returns
    -------
    PQCContainer
        Parsed container with all fields validated.

    Raises
    ------
    PQCFormatError
        On any validation failure: bad magic, unsupported version, truncated
        data, oversized KEM ciphertext, or malformed algorithm field.
    """
    if len(data) < HEADER_SIZE + NONCE_SIZE:
        raise PQCFormatError(
            f"File too small to be a valid .pqc container ({len(data)} bytes)."
        )

    magic, version, alg_padded, kem_ct_len = _HEADER_STRUCT.unpack_from(data, 0)

    if magic != MAGIC:
        raise PQCFormatError(
            f"Invalid magic bytes: expected {MAGIC!r}, got {magic!r}. "
            "Is this a .pqc file?"
        )

    if version not in PQCContainer.SUPPORTED_VERSIONS:
        raise PQCFormatError(
            f"Unsupported .pqc format version {version}. "
            f"This SDK supports versions: {sorted(PQCContainer.SUPPORTED_VERSIONS)}."
        )

    # SEC-03: Reject absurdly large KEM ciphertext lengths before allocating.
    if kem_ct_len > MAX_KEM_CT_SIZE:
        raise PQCFormatError(
            f"KEM ciphertext length {kem_ct_len} B exceeds maximum allowed "
            f"{MAX_KEM_CT_SIZE} B — possible malformed or malicious file."
        )

    # SEC-06: Decode algorithm field strictly — reject replacement characters.
    try:
        algorithm = alg_padded.rstrip(b"\x00").decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        raise PQCFormatError(
            f"Algorithm field contains non-ASCII bytes: {exc}. "
            "File may be corrupt or tampered."
        ) from exc

    offset = HEADER_SIZE
    expected_total = HEADER_SIZE + kem_ct_len + NONCE_SIZE
    if len(data) < expected_total:
        raise PQCFormatError(
            f"File is truncated: expected at least {expected_total} bytes, "
            f"got {len(data)} bytes."
        )

    kem_ciphertext = data[offset : offset + kem_ct_len]
    offset += kem_ct_len

    nonce = data[offset : offset + NONCE_SIZE]
    offset += NONCE_SIZE

    payload = data[offset:]
    if len(payload) < MIN_PAYLOAD_SIZE:
        raise PQCFormatError(
            f"Payload section is too small ({len(payload)} B < {MIN_PAYLOAD_SIZE} B) "
            "— file may be corrupt."
        )

    container = PQCContainer(
        version=version,
        algorithm=algorithm,
        kem_ciphertext=kem_ciphertext,
        nonce=nonce,
        payload=payload,
    )
    logger.debug(
        "Deserialized .pqc container: version=%d, algorithm=%s, "
        "kem_ct=%d B, nonce=%d B, payload=%d B",
        version,
        algorithm,
        len(kem_ciphertext),
        len(nonce),
        len(payload),
    )
    return container
