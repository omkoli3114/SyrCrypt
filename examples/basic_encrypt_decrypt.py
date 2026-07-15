"""
PQC Secure — Basic Encrypt / Decrypt Example
=============================================

This example demonstrates the full end-to-end workflow using the
PQC Secure Python SDK:

1. Generate a quantum-safe ML-KEM-768 keypair
2. Encrypt a file into a .pqc container
3. Decrypt the .pqc container and verify the result

Run this script from the pqc-secure/ directory:

    python examples/basic_encrypt_decrypt.py

Requirements:
    pip install -e .
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

# Make sure the package is importable when running directly from source
sys.path.insert(0, str(Path(__file__).parent.parent))

from pqc_secure import Client, PQCDecryptionError, PQCError


def main() -> None:
    print("=" * 60)
    print("  PQC Secure — Basic Encrypt / Decrypt Demo")
    print("=" * 60)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        client = Client()

        # ------------------------------------------------------------------
        # Step 1: Create a sample plaintext file
        # ------------------------------------------------------------------
        input_file = tmp_path / "secret.txt"
        original_message = (
            b"Hello, Post-Quantum World!\n"
            b"This file is protected by ML-KEM-768 + AES-256-GCM.\n"
            b"No classical or quantum computer can break this encryption.\n"
        )
        input_file.write_bytes(original_message)
        print(f"\n[1] Created plaintext file: {input_file.name}")
        print(f"    Content: {original_message.decode().splitlines()[0]!r}")

        # ------------------------------------------------------------------
        # Step 2: Generate an ML-KEM-768 keypair
        # ------------------------------------------------------------------
        key_dir = tmp_path / "keys"
        pub_path, priv_path = client.generate_keys(output_dir=key_dir, name="alice")
        print(f"\n[2] Generated keypair:")
        print(f"    Public key  → {pub_path.name} ({pub_path.stat().st_size} bytes)")
        print(f"    Private key → {priv_path.name} ({priv_path.stat().st_size} bytes)")

        # ------------------------------------------------------------------
        # Step 3: Encrypt the file (only the public key is needed)
        # ------------------------------------------------------------------
        encrypted_file = tmp_path / "secret.pqc"
        client.encrypt_file(
            input_path=input_file,
            output_path=encrypted_file,
            public_key_path=pub_path,
        )
        print(f"\n[3] Encrypted file:")
        print(f"    {input_file.name} ({input_file.stat().st_size} B) "
              f"→ {encrypted_file.name} ({encrypted_file.stat().st_size} B)")
        print(f"    First 4 bytes (magic): {encrypted_file.read_bytes()[:4]!r}")

        # ------------------------------------------------------------------
        # Step 4: Decrypt the file (only the private key is needed)
        # ------------------------------------------------------------------
        decrypted_file = tmp_path / "secret_recovered.txt"
        client.decrypt_file(
            input_path=encrypted_file,
            output_path=decrypted_file,
            private_key_path=priv_path,
        )
        recovered = decrypted_file.read_bytes()
        print(f"\n[4] Decrypted file:")
        print(f"    Content: {recovered.decode().splitlines()[0]!r}")

        # ------------------------------------------------------------------
        # Step 5: Verify
        # ------------------------------------------------------------------
        match = original_message == recovered
        print(f"\n[5] Verification: {'✓ PASS — plaintext matches!' if match else '✗ FAIL'}")

        # ------------------------------------------------------------------
        # Bonus: Demonstrate wrong-key error handling
        # ------------------------------------------------------------------
        print("\n[Bonus] Demonstrating wrong-key error handling …")
        _, wrong_priv = client.generate_keys(tmp_path / "wrong_keys", name="bob")
        try:
            client.decrypt_file(encrypted_file, tmp_path / "bad.txt", wrong_priv)
            print("  ✗ ERROR: Should have raised PQCDecryptionError!")
        except PQCDecryptionError as exc:
            print(f"  ✓ PQCDecryptionError raised as expected: {exc}")
        except PQCError as exc:
            print(f"  ✓ PQCError raised as expected: {exc}")

    print("\nDone.")


if __name__ == "__main__":
    main()
