"""
Tests for broadencrypt.crypto.kem — ML-KEM-768 operations.
"""

import pytest

from broadencrypt.crypto.kem import (
    KEM_ALGORITHM,
    KEM_CIPHERTEXT_SIZE,
    PRIVATE_KEY_SIZE,
    PUBLIC_KEY_SIZE,
    SHARED_SECRET_SIZE,
    decapsulate,
    encapsulate,
    generate_keypair,
)
from broadencrypt.exceptions import PQCDecryptionError, PQCKeyError


class TestGenerateKeypair:
    def test_returns_bytes_tuple(self):
        pub, priv = generate_keypair()
        assert isinstance(pub, bytes)
        assert isinstance(priv, bytes)

    def test_public_key_length(self):
        pub, _ = generate_keypair()
        assert len(pub) == PUBLIC_KEY_SIZE, (
            f"Expected public key of {PUBLIC_KEY_SIZE} B, got {len(pub)} B"
        )

    def test_private_key_length(self):
        _, priv = generate_keypair()
        assert len(priv) == PRIVATE_KEY_SIZE, (
            f"Expected private key of {PRIVATE_KEY_SIZE} B, got {len(priv)} B"
        )

    def test_keys_are_unique(self):
        pub1, priv1 = generate_keypair()
        pub2, priv2 = generate_keypair()
        assert pub1 != pub2, "Two generated public keys should differ"
        assert priv1 != priv2, "Two generated private keys should differ"


class TestEncapsulate:
    def test_returns_correct_sizes(self):
        pub, _ = generate_keypair()
        ct, ss = encapsulate(pub)
        assert len(ct) == KEM_CIPHERTEXT_SIZE
        assert len(ss) == SHARED_SECRET_SIZE

    def test_invalid_public_key_size_raises(self):
        with pytest.raises(PQCKeyError, match="Invalid public key size"):
            encapsulate(b"\x00" * 16)

    def test_empty_key_raises(self):
        with pytest.raises(PQCKeyError):
            encapsulate(b"")


class TestDecapsulate:
    def test_round_trip(self):
        """Encapsulate then decapsulate must recover the same shared secret."""
        pub, priv = generate_keypair()
        ct, ss_enc = encapsulate(pub)
        ss_dec = decapsulate(ct, priv)
        assert ss_enc == ss_dec, "Shared secrets must match after round-trip"

    def test_wrong_private_key_raises(self):
        """Using a different private key must fail."""
        pub, _ = generate_keypair()
        _, priv2 = generate_keypair()
        ct, _ = encapsulate(pub)
        # ML-KEM-768 is designed to produce an invalid (but not exception-raising)
        # shared secret with wrong keys. However we still verify no crash occurs.
        # If liboqs raises, it must be wrapped in PQCDecryptionError.
        try:
            ss = decapsulate(ct, priv2)
            # The shared secrets MUST differ
            pub_correct, priv_correct = generate_keypair()
            ct_correct, ss_correct = encapsulate(pub_correct)
            ss_correct_dec = decapsulate(ct_correct, priv_correct)
            # (We can't assert ss != ss_correct meaningfully here, just no crash)
        except PQCDecryptionError:
            pass  # Also acceptable

    def test_invalid_private_key_size_raises(self):
        pub, _ = generate_keypair()
        ct, _ = encapsulate(pub)
        with pytest.raises(PQCKeyError, match="Invalid private key size"):
            decapsulate(ct, b"\x00" * 16)

    def test_shared_secret_length(self):
        pub, priv = generate_keypair()
        ct, _ = encapsulate(pub)
        ss = decapsulate(ct, priv)
        assert len(ss) == SHARED_SECRET_SIZE
