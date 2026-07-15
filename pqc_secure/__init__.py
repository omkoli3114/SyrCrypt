"""
PQC Secure — Public package API.

Import surface for end users::

    from pqc_secure import Client
    from pqc_secure import PQCError, PQCDecryptionError, PQCFormatError, PQCKeyError

Everything else is considered an internal implementation detail.
"""

from pqc_secure._version import __version__
from pqc_secure.client import Client
from pqc_secure.exceptions import (
    PQCDecryptionError,
    PQCEncryptionError,
    PQCError,
    PQCFormatError,
    PQCKeyError,
)

__all__ = [
    "__version__",
    "Client",
    # Exceptions
    "PQCError",
    "PQCKeyError",
    "PQCDecryptionError",
    "PQCEncryptionError",
    "PQCFormatError",
]
