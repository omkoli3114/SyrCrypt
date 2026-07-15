"""
PQC Secure — Public package API.

Import surface for end users::

    from syrcrypt import Client
    from syrcrypt import PQCError, PQCDecryptionError, PQCFormatError, PQCKeyError

Everything else is considered an internal implementation detail.
"""

from syrcrypt._version import __version__
from syrcrypt.client import Client
from syrcrypt.exceptions import (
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
