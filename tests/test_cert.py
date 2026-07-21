"""
Tests for broadencrypt.pki — Post-Quantum Certificate Authority operations.
"""

import base64
import json
import pytest
from datetime import datetime, timedelta

from broadencrypt.crypto.sig import generate_sig_keypair
from broadencrypt.crypto.kem import generate_keypair
from broadencrypt.pki import create_certificate, verify_certificate, PQCCertificateError


class TestPQCCertificates:
    def test_create_and_verify_success(self):
        # 1. Generate keys
        ca_pub, ca_sec = generate_sig_keypair()
        client_pub, _ = generate_keypair()

        # 2. Create signed cert
        cert_json = create_certificate(
            subject="device-001",
            public_kem_key=client_pub,
            ca_private_key=ca_sec,
            days_valid=30,
        )

        assert isinstance(cert_json, str)
        cert_data = json.loads(cert_json)
        assert "metadata" in cert_data
        assert "ca_signature" in cert_data

        # 3. Verify cert
        metadata = verify_certificate(cert_json, ca_pub)
        assert metadata["subject"] == "device-001"
        assert metadata["public_kem_key"] == base64.b64encode(client_pub).decode("utf-8")

    def test_verify_fails_on_tampering(self):
        ca_pub, ca_sec = generate_sig_keypair()
        client_pub, _ = generate_keypair()

        cert_json = create_certificate("device-001", client_pub, ca_sec)
        cert = json.loads(cert_json)
        
        # Tamper with subject name
        cert["metadata"]["subject"] = "device-002"
        tampered_cert_json = json.dumps(cert)

        with pytest.raises(PQCCertificateError, match="signature verification failed"):
            verify_certificate(tampered_cert_json, ca_pub)

    def test_verify_fails_with_expired_cert(self):
        ca_pub, ca_sec = generate_sig_keypair()
        client_pub, _ = generate_keypair()

        # Create certificate with -1 days validity (already expired)
        cert_json = create_certificate("device-001", client_pub, ca_sec, days_valid=-1)

        with pytest.raises(PQCCertificateError, match="expired"):
            verify_certificate(cert_json, ca_pub)
