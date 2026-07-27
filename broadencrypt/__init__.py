"""
BroadEncrypt — Public package API.

Import surface for end users::

    from broadencrypt import Client
    from broadencrypt import PQCError, PQCDecryptionError, PQCFormatError, PQCKeyError

Everything else is considered an internal implementation detail.
"""

try:
    import oqs  # noqa: F401
except ImportError:
    raise ImportError(
        "BroadEncrypt requires liboqs-python, which is not on PyPI.\n"
        "Install it first:\n\n"
        "  pip install git+https://github.com/open-quantum-safe/liboqs-python.git\n"
    ) from None

from broadencrypt._version import __version__
from broadencrypt.client import Client
from broadencrypt.exceptions import (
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
