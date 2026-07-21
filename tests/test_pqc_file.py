"""
Tests for broadencrypt.formats.pqc_file — .pqc binary format serialization.
Includes security regression tests for SEC-03 and SEC-06.
"""

import os
import struct

import pytest

from broadencrypt.formats.pqc_file import (
    ALGORITHM_FIELD_SIZE,
    MAX_KEM_CT_SIZE,
    FORMAT_VERSION,
    HEADER_SIZE,
    MAGIC,
    NONCE_SIZE,
    PQCContainer,
    deserialize,
    serialize,
)
from broadencrypt.exceptions import PQCFormatError


def _make_blob(
    kem_ct: bytes = b"\xab" * 1088,
    nonce: bytes = b"\xcd" * 12,
    payload: bytes = b"\xef" * 64,
    algorithm: str = "ML-KEM-768",
) -> bytes:
    return serialize(kem_ct, nonce, payload, algorithm=algorithm)


class TestSerialize:
    def test_starts_with_magic(self):
        blob = _make_blob()
        assert blob[:4] == MAGIC

    def test_version_byte(self):
        blob = _make_blob()
        assert blob[4] == FORMAT_VERSION

    def test_algorithm_field_padded(self):
        blob = _make_blob(algorithm="ML-KEM-768")
        alg_raw = blob[5:21]
        alg_str = alg_raw.rstrip(b"\x00").decode("ascii")
        assert alg_str == "ML-KEM-768"

    def test_kem_ct_length_field(self):
        kem_ct = b"\xaa" * 512
        blob = serialize(kem_ct, b"\x00" * 12, b"\x00" * 32)
        # KEM CT length is at offset 21, big-endian uint32
        ct_len = struct.unpack_from(">I", blob, 21)[0]
        assert ct_len == 512

    def test_total_size(self):
        kem_ct = b"\xaa" * 1088
        nonce = b"\xbb" * 12
        payload = b"\xcc" * 64
        blob = serialize(kem_ct, nonce, payload)
        expected = HEADER_SIZE + len(kem_ct) + len(nonce) + len(payload)
        assert len(blob) == expected

    def test_algorithm_too_long_raises(self):
        long_alg = "A" * (ALGORITHM_FIELD_SIZE + 1)
        with pytest.raises(PQCFormatError, match="exceeds"):
            serialize(b"\x00" * 1088, b"\x00" * 12, b"\x00" * 32, algorithm=long_alg)

    def test_wrong_nonce_length_raises(self):
        with pytest.raises(PQCFormatError, match="Nonce must be"):
            serialize(b"\x00" * 1088, b"\x00" * 8, b"\x00" * 32)


class TestDeserialize:
    def test_round_trip(self):
        kem_ct = os.urandom(1088)
        nonce = os.urandom(12)
        payload = os.urandom(64)
        blob = serialize(kem_ct, nonce, payload)
        container = deserialize(blob)
        assert container.kem_ciphertext == kem_ct
        assert container.nonce == nonce
        assert container.payload == payload

    def test_version_field(self):
        blob = _make_blob()
        container = deserialize(blob)
        assert container.version == FORMAT_VERSION

    def test_algorithm_field(self):
        blob = _make_blob(algorithm="ML-KEM-768")
        container = deserialize(blob)
        assert container.algorithm == "ML-KEM-768"

    def test_returns_pqc_container(self):
        blob = _make_blob()
        container = deserialize(blob)
        assert isinstance(container, PQCContainer)

    def test_bad_magic_raises(self):
        blob = bytearray(_make_blob())
        blob[0] = 0xFF  # corrupt the magic
        with pytest.raises(PQCFormatError, match="magic bytes"):
            deserialize(bytes(blob))

    def test_unsupported_version_raises(self):
        blob = bytearray(_make_blob())
        blob[4] = 99  # unsupported version
        with pytest.raises(PQCFormatError, match="Unsupported"):
            deserialize(bytes(blob))

    def test_truncated_file_raises(self):
        with pytest.raises(PQCFormatError, match="too small"):
            deserialize(b"\x00" * 4)

    def test_small_payload_raises(self):
        """Payload shorter than the AES-GCM auth tag (16 B) must be rejected."""
        alg = b"ML-KEM-768\x00\x00\x00\x00\x00\x00"
        header = struct.pack(">4sB16sI", MAGIC, FORMAT_VERSION, alg, 0)
        nonce = b"\x00" * NONCE_SIZE
        # Only 1 byte payload — less than MIN_PAYLOAD_SIZE
        with pytest.raises(PQCFormatError, match="too small"):
            deserialize(header + nonce + b"\x00")


# ---------------------------------------------------------------------------
# Security regression tests (SEC-03, SEC-06, SEC-07)
# ---------------------------------------------------------------------------

class TestSecurityRegressions:
    """Tests that verify specific CVE-class vulnerabilities are fixed."""

    def test_sec03_oversized_kem_ct_len_raises(self):
        """SEC-03: kem_ct_len > MAX_KEM_CT_SIZE must be rejected immediately."""
        alg = b"ML-KEM-768\x00\x00\x00\x00\x00\x00"
        evil_len = MAX_KEM_CT_SIZE + 1
        header = struct.pack(">4sB16sI", MAGIC, FORMAT_VERSION, alg, evil_len)
        with pytest.raises(PQCFormatError, match="exceeds maximum"):
            deserialize(header + b"\x00" * 100)

    def test_sec06_non_ascii_algorithm_raises(self):
        """SEC-06: Non-ASCII bytes in algorithm field must raise PQCFormatError."""
        evil_alg = b"ML-KEM-768\xff\x00\x00\x00\x00\x00"
        header = struct.pack(">4sB16sI", MAGIC, FORMAT_VERSION, evil_alg, 1088)
        nonce = b"\x00" * NONCE_SIZE
        payload = b"\x00" * 32
        kem_ct = b"\x00" * 1088
        with pytest.raises(PQCFormatError, match="non-ASCII"):
            deserialize(header + kem_ct + nonce + payload)

    def test_sec07_path_traversal_name_raises(self):
        """SEC-07: Key name with path separators must be rejected."""
        import tempfile
        from broadencrypt.keys.manager import KeyManager
        from broadencrypt.exceptions import PQCKeyError
        with tempfile.TemporaryDirectory() as tmp:
            manager = KeyManager(output_dir=tmp)
            with pytest.raises(PQCKeyError, match="invalid characters"):
                manager.save_keypair(b"\x00" * 1184, b"\x00" * 2400, name="../../evil")

    def test_sec07_slash_in_name_raises(self):
        """SEC-07: Slash in key name must also be rejected."""
        import tempfile
        from broadencrypt.keys.manager import KeyManager
        from broadencrypt.exceptions import PQCKeyError
        with tempfile.TemporaryDirectory() as tmp:
            manager = KeyManager(output_dir=tmp)
            with pytest.raises(PQCKeyError, match="invalid characters"):
                manager.save_keypair(b"\x00" * 1184, b"\x00" * 2400, name="alice/evil")
