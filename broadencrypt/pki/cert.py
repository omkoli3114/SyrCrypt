"""
BroadEncrypt — Post-Quantum PKI and Certificate Authority support.

Defines the JSON certificate structure verified with ML-DSA-65 signatures.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from typing import Dict

from broadencrypt.crypto.sig import sign, verify
from broadencrypt.exceptions import PQCError


class PQCCertificateError(PQCError):
    """Raised when a post-quantum certificate is invalid, expired, or tampered."""
    pass


def create_certificate(
    subject: str,
    public_kem_key: bytes,
    ca_private_key: bytes,
    days_valid: int = 365,
) -> str:
    """
    Create an ML-DSA-65 signed JSON certificate containing a client's ML-KEM-768 public key.

    Parameters
    ----------
    subject:
        Identity of the client device (e.g. hostname or device ID).
    public_kem_key:
        Raw bytes of the client's ML-KEM-768 public key.
    ca_private_key:
        Raw bytes of the CA's ML-DSA-65 secret key.
    days_valid:
        Number of days before the certificate expires.

    Returns
    -------
    str
        JSON-serialized signed certificate.
    """
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    valid_from = now.isoformat() + "Z"
    valid_until = (now + timedelta(days=days_valid)).isoformat() + "Z"

    # Encode the public KEM key as base64
    pub_kem_b64 = base64.b64encode(public_kem_key).decode("utf-8")

    # Construct the metadata dictionary to be signed
    metadata = {
        "subject": subject,
        "public_kem_key": pub_kem_b64,
        "valid_from": valid_from,
        "valid_until": valid_until,
    }

    # Deterministic signing payload (sorted keys, compact JSON)
    sign_payload = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
    
    # Generate ML-DSA-65 signature
    sig_bytes = sign(sign_payload, ca_private_key)
    sig_b64 = base64.b64encode(sig_bytes).decode("utf-8")

    # Combine metadata and signature
    certificate = {
        "metadata": metadata,
        "ca_signature": sig_b64,
    }

    return json.dumps(certificate, indent=2)


def verify_certificate(cert_json: str, ca_public_key: bytes) -> Dict[str, str]:
    """
    Verify the signature and lifetime of a JSON certificate.

    Parameters
    ----------
    cert_json:
        JSON string of the certificate.
    ca_public_key:
        CA's public ML-DSA-65 signature key.

    Returns
    -------
    dict
        The verified metadata dictionary.

    Raises
    ------
    PQCCertificateError
        If signature verification fails or the certificate is expired.
    """
    try:
        cert = json.loads(cert_json)
        metadata = cert["metadata"]
        sig_b64 = cert["ca_signature"]
    except Exception as e:
        raise PQCCertificateError(f"Malformed certificate JSON structure: {e}")

    # Reconstruct signing payload
    sign_payload = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
    
    try:
        signature = base64.b64decode(sig_b64)
    except Exception:
        raise PQCCertificateError("Invalid base64 signature encoding.")

    # Verify signature
    if not verify(sign_payload, signature, ca_public_key):
        raise PQCCertificateError("Certificate signature verification failed (tampered certificate).")

    # Verify date range
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    try:
        # Strip trailing Z for datetime parsing
        from_str = metadata["valid_from"].rstrip("Z")
        until_str = metadata["valid_until"].rstrip("Z")
        valid_from = datetime.fromisoformat(from_str)
        valid_until = datetime.fromisoformat(until_str)
    except Exception as e:
        raise PQCCertificateError(f"Invalid timestamp format in certificate: {e}")

    if now < valid_from:
        raise PQCCertificateError(f"Certificate is not yet valid (starts at {metadata['valid_from']}).")
    if now > valid_until:
        raise PQCCertificateError(f"Certificate has expired (expired at {metadata['valid_until']}).")

    return metadata
