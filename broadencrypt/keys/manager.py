"""
PQC Secure — Key file I/O helpers.

Provides :class:`KeyManager` for loading and saving raw public/private key
bytes with clear error messages and hardened file permissions.

Security
--------
- Private keys are written with owner-only permissions (``0o600`` on POSIX).
- The ``name`` parameter is validated to prevent path traversal.
"""

from __future__ import annotations

import logging
import os
import re
import stat
from pathlib import Path

from broadencrypt.exceptions import PQCKeyError
from broadencrypt.keys.sealing import seal_key, unseal_key

logger = logging.getLogger(__name__)

# Only allow safe characters in key names to prevent path traversal
_SAFE_NAME_RE = re.compile(r'^[a-zA-Z0-9_\-]+$')

# Maximum key file size we will read (must be well above PRIVATE_KEY_SIZE=2400)
_MAX_KEY_FILE_SIZE: int = 8192  # 8 KB


def _validate_name(name: str) -> None:
    """Raise :class:`PQCKeyError` if *name* contains unsafe characters."""
    if not _SAFE_NAME_RE.match(name):
        raise PQCKeyError(
            f"Key name {name!r} contains invalid characters. "
            "Only alphanumeric characters, hyphens, and underscores are allowed."
        )


class KeyManager:
    """
    Handles reading and writing ML-KEM-768 key files.

    Keys are stored as raw binary files (no encoding, no headers) or as sealed
    key envelopes (.key.enc) locked by the OS Keychain.

    Parameters
    ----------
    output_dir:
        Default directory for :meth:`save_keypair`. Defaults to the current
        working directory.
    """

    def __init__(self, output_dir: str | Path = ".") -> None:
        self.output_dir = Path(output_dir).expanduser()

    # ------------------------------------------------------------------
    # Saving
    # ------------------------------------------------------------------

    def save_keypair(
        self,
        public_key: bytes,
        private_key: bytes,
        name: str = "key",
        seal: bool = False,
    ) -> tuple[Path, Path]:
        """
        Write a keypair to *output_dir*.

        Parameters
        ----------
        public_key:
            Raw public key bytes.
        private_key:
            Raw private key bytes.
        name:
            Base name prefix for the generated files.
            Must contain only alphanumeric characters, hyphens, or underscores.
            Produces ``<name>_public.key`` and ``<name>_private.key`` (or ``_private.key.enc``).
        seal:
            If True, seals the private key using the OS secure credentials store.

        Returns
        -------
        tuple[Path, Path]
            ``(public_key_path, private_key_path)``

        Raises
        ------
        PQCKeyError
            If *name* contains invalid characters, the output directory cannot
            be created, or files cannot be written.
        """
        # SEC-07: validate name before constructing any path
        _validate_name(name)

        try:
            self.output_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise PQCKeyError(
                f"Cannot create output directory '{self.output_dir}': {exc}"
            ) from exc

        pub_path = self.output_dir / f"{name}_public.key"
        
        if seal:
            priv_path = self.output_dir / f"{name}_private.key.enc"
            private_key_data = seal_key(private_key, name)
        else:
            priv_path = self.output_dir / f"{name}_private.key"
            private_key_data = private_key

        # Public key: normal permissions (readable by others)
        self._write_key(pub_path, public_key, private=False)
        # SEC-01: Private key: owner-only permissions
        self._write_key(priv_path, private_key_data, private=True)

        logger.info("Keypair saved: %s, %s", pub_path, priv_path)
        return pub_path, priv_path

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def load_public_key(self, path: str | Path) -> bytes:
        """
        Load a public key from *path*.

        Parameters
        ----------
        path:
            Filesystem path to the ``.key`` file.

        Returns
        -------
        bytes
            Raw public key bytes.

        Raises
        ------
        PQCKeyError
            If the file does not exist or is unreadable.
        """
        return self._read_key(path, label="public key")

    def load_private_key(self, path: str | Path) -> bytes:
        """
        Load a private key from *path*, automatically unsealing if it is encrypted.

        Parameters
        ----------
        path:
            Filesystem path to the ``.key`` or ``.key.enc`` file.

        Returns
        -------
        bytes
            Raw private key bytes.

        Raises
        ------
        PQCKeyError
            If the file does not exist, is unreadable, or OS Keychain validation fails.
        """
        p = Path(path)
        raw_data = self._read_key(p, label="private key")
        
        # If it has the encrypted/sealed file extension, unseal it
        if p.name.endswith(".key.enc"):
            key_name = p.name.replace("_private.key.enc", "")
            return unseal_key(raw_data, key_name)
            
        return raw_data

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _read_key(path: str | Path, label: str = "key") -> bytes:
        p = Path(path)
        if not p.exists():
            raise PQCKeyError(f"Key file not found: {p}")
        if not p.is_file():
            raise PQCKeyError(f"Key path is not a file: {p}")

        # Guard against loading unexpectedly large files
        size = p.stat().st_size
        if size > _MAX_KEY_FILE_SIZE:
            raise PQCKeyError(
                f"Key file is too large ({size} B > {_MAX_KEY_FILE_SIZE} B): {p}"
            )

        try:
            data = p.read_bytes()
        except OSError as exc:
            raise PQCKeyError(f"Cannot read {label} from '{p}': {exc}") from exc
        if not data:
            raise PQCKeyError(f"Key file is empty: {p}")
        logger.debug("Loaded %s from '%s' (%d B)", label, p, len(data))
        return data

    @staticmethod
    def _write_key(path: Path, data: bytes, *, private: bool = False) -> None:
        """Write *data* to *path*, optionally enforcing owner-only permissions."""
        try:
            if private and os.name == "posix":
                # SEC-01: Create with O_CREAT | O_WRONLY and mode 0o600
                # so the file is never world-readable even momentarily.
                fd = os.open(
                    path,
                    os.O_CREAT | os.O_WRONLY | os.O_TRUNC,
                    stat.S_IRUSR | stat.S_IWUSR,  # 0o600
                )
                try:
                    with os.fdopen(fd, "wb") as f:
                        f.write(data)
                except Exception:
                    os.close(fd)
                    raise
            else:
                # On Windows (or for public keys) use standard write.
                # Windows ACLs inherit from parent directory.
                path.write_bytes(data)
        except OSError as exc:
            raise PQCKeyError(f"Cannot write key to '{path}': {exc}") from exc
        logger.debug("Wrote %d B to '%s' (private=%s)", len(data), path, private)
