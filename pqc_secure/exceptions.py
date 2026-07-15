"""
PQC Secure — Exception hierarchy.

All exceptions raised by the SDK are subclasses of :class:`PQCError` so
callers can catch the entire SDK with a single ``except PQCError`` clause
while still being able to distinguish specific failure modes.
"""


class PQCError(Exception):
    """Base exception for all PQC Secure errors."""


class PQCKeyError(PQCError):
    """
    Raised when a key file cannot be found, read, or has an unexpected size.

    Examples
    --------
    - Key file path does not exist
    - Key file is empty or corrupt
    """


class PQCDecryptionError(PQCError):
    """
    Raised when decryption fails due to an incorrect key or tampered ciphertext.

    This wraps ``cryptography.exceptions.InvalidTag`` (AES-GCM authentication
    failure) and liboqs decapsulation errors.
    """


class PQCFormatError(PQCError):
    """
    Raised when a ``.pqc`` file fails format validation.

    Examples
    --------
    - Missing magic bytes
    - Unsupported format version
    - Truncated payload
    """


class PQCEncryptionError(PQCError):
    """
    Raised when encryption fails unexpectedly.

    This should be rare; most failures surface as :class:`PQCKeyError`
    before the encryption step is reached.
    """
