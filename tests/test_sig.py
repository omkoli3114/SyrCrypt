"""
Tests for broadencrypt.crypto.sig — ML-DSA-65 signature operations.
"""

import pytest

from broadencrypt.crypto.sig import (
    SIG_ALGORITHM,
    generate_sig_keypair,
    sign,
    verify,
)
from broadencrypt.exceptions import PQCKeyError


class TestMLDSASignatures:
    def test_generate_sig_keypair(self):
        pub, sec = generate_sig_keypair()
        assert isinstance(pub, bytes)
        assert isinstance(sec, bytes)
        assert len(pub) > 0
        assert len(sec) > 0
        assert pub != sec

    def test_sign_and_verify_success(self):
        pub, sec = generate_sig_keypair()
        message = b"Quantum-safe authentication message."
        signature = sign(message, sec)
        assert isinstance(signature, bytes)
        assert len(signature) > 0

        # Successful verification
        assert verify(message, signature, pub) is True

    def test_verify_fails_with_altered_message(self):
        pub, sec = generate_sig_keypair()
        message = b"Original message."
        signature = sign(message, sec)
        
        # Altered message
        altered_message = b"Tampered message."
        assert verify(altered_message, signature, pub) is False

    def test_verify_fails_with_altered_signature(self):
        pub, sec = generate_sig_keypair()
        message = b"Original message."
        signature = bytearray(sign(message, sec))
        
        # Corrupt one byte of the signature
        signature[0] ^= 0xFF
        assert verify(message, bytes(signature), pub) is False

    def test_verify_fails_with_wrong_public_key(self):
        _, sec1 = generate_sig_keypair()
        pub2, _ = generate_sig_keypair()
        message = b"Original message."
        signature = sign(message, sec1)

        # Verification with key 2 should fail
        assert verify(message, signature, pub2) is False

    def test_signing_with_invalid_secret_key_raises(self):
        message = b"Message"
        with pytest.raises(PQCKeyError):
            sign(message, b"invalid_secret_key_bytes")
