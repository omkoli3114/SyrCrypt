# Examples

Runnable scripts demonstrating the PQC Secure SDK.

## [`basic_encrypt_decrypt.py`](basic_encrypt_decrypt.py)

Full end-to-end demo:
1. Creates a sample plaintext file
2. Generates an ML-KEM-768 keypair
3. Encrypts the file into a `.pqc` container
4. Decrypts and verifies the recovered plaintext
5. Demonstrates error handling with a wrong key

**Run:**
```bash
cd pqc-secure/
pip install -e .
python examples/basic_encrypt_decrypt.py
```
