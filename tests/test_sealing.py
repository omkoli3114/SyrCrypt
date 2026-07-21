"""
Tests for broadencrypt.keys.sealing — OS-native key sealing and unsealing.
"""

import pytest

from broadencrypt.exceptions import PQCKeyError
from broadencrypt.keys.manager import KeyManager
from broadencrypt.crypto.kem import generate_keypair, PRIVATE_KEY_SIZE


class TestKeySealing:
    def test_seal_and_unseal_roundtrip(self, tmp_path):
        pub, priv = generate_keypair()
        
        # Initialize KeyManager pointing to temp directory
        manager = KeyManager(output_dir=tmp_path)
        
        # Save sealed keypair
        pub_path, priv_path = manager.save_keypair(pub, priv, name="testkey", seal=True)
        
        assert priv_path.suffix == ".enc"
        assert priv_path.name == "testkey_private.key.enc"
        
        # Verify content on disk is encrypted (size is different and doesn't match original raw private key)
        encrypted_data = priv_path.read_bytes()
        assert len(encrypted_data) != PRIVATE_KEY_SIZE
        
        # Load and unseal private key
        recovered_priv = manager.load_private_key(priv_path)
        assert recovered_priv == priv, "Unsealed private key does not match original"

    def test_unseal_with_wrong_key_name_fails(self, tmp_path):
        pub, priv = generate_keypair()
        manager = KeyManager(output_dir=tmp_path)
        
        # Save sealed keypair
        _, priv_path = manager.save_keypair(pub, priv, name="correctkey", seal=True)
        
        # Attempting to load by renaming the file or name mapping will fail tag check
        renamed_path = tmp_path / "wrongkey_private.key.enc"
        renamed_path.write_bytes(priv_path.read_bytes())
        
        with pytest.raises(PQCKeyError, match="Master key for 'wrongkey' not found"):
            manager.load_private_key(renamed_path)
